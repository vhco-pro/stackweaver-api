// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"gorm.io/gorm"
)

var verificationClasses = []string{
	storageverify.StateLost, storageverify.StateUnseen, storageverify.StateUnfinalized, storageverify.Blocked,
	storageverify.Registry, storageverify.Held, storageverify.History, storageverify.Cache, storageverify.Unreferenced, storageverify.InFlight,
}

var defaultFailOn = map[string]bool{
	storageverify.StateLost: true, storageverify.StateUnseen: true, storageverify.StateUnfinalized: true,
	storageverify.Blocked: true, storageverify.Registry: true,
}

const unscopedStateHint = "To check for state whose workspace is absent from the database, run without --workspace or --organization"

type verificationOptions struct {
	scope            storageverify.Scope
	deep, live, json bool
	failOn           map[string]bool
}

type verificationReport struct {
	Complete bool                    `json:"complete"`
	Counts   map[string]int          `json:"counts"`
	Findings []storageverify.Finding `json:"findings"`
}

func (opts verificationOptions) validateScope(db *gorm.DB) error {
	scope := opts.scope
	if opts.deep && scope.Kinds["kept-state-part"] {
		return errors.New("--kinds kept-state-part is unavailable with --deep. Use kept-state")
	}
	if !opts.deep && scope.Kinds["kept-state"] {
		return errors.New("--kinds kept-state requires --deep. Use kept-state-part for a metadata check")
	}
	if !slices.ContainsFunc(storageverify.Kinds, func(kind string) bool {
		switch kind {
		case "kept-state":
			return opts.deep && scope.Includes(kind)
		case "kept-state-part":
			return !opts.deep && scope.Includes(kind)
		default:
			return scope.Includes(kind)
		}
	}) {
		return errors.New("flags select no storage checks")
	}
	if scope.OrganizationID != uuid.Nil {
		var count int64
		if err := db.Table("organizations").Where("id = ?", scope.OrganizationID).Count(&count).Error; err != nil {
			return errors.New("checking the organization scope: database query failed")
		}
		if count == 0 {
			return errors.New("organization is absent from the database. " + unscopedStateHint)
		}
	}
	if scope.WorkspaceID != "" {
		query := db.Table("workspaces w").Where("w.id = ?", scope.WorkspaceID)
		if scope.OrganizationID != uuid.Nil {
			query = query.Joins("JOIN projects p ON p.id = w.project_id").Where("p.organization_id = ?", scope.OrganizationID)
		}
		var count int64
		if err := query.Count(&count).Error; err != nil {
			return errors.New("checking the workspace scope: database query failed")
		}
		if count == 0 {
			if scope.OrganizationID != uuid.Nil {
				return errors.New("workspace is outside the selected organization or absent from the database. To check for unseen state, run without --workspace or --organization")
			}
			return errors.New("workspace is absent from the database. To check for unseen state, run without --workspace or --organization")
		}
	}
	return nil
}

func runStorageVerification(ctx context.Context, db *gorm.DB, store storage.Client, stdout, stderr io.Writer,
	sealer storage.Sealer, opts verificationOptions,
) int {
	result := verificationReport{
		Counts: make(map[string]int, len(verificationClasses)), Findings: []storageverify.Finding{},
	}
	for _, class := range verificationClasses {
		result.Counts[class] = 0
	}
	shown := make(map[string]int)
	unreferenced := make(map[string]int)
	reportedPublications := make(map[string]bool)
	hasMissingPhaseLog := false
	report := func(f storageverify.Finding) {
		if f.Class == storageverify.InFlight && f.Kind == "state-publication" {
			if reportedPublications[f.RowID] {
				return
			}
			reportedPublications[f.RowID] = true
		}
		result.Counts[f.Class]++
		if opts.json {
			result.Findings = append(result.Findings, f)
			return
		}
		if f.Class == storageverify.Unreferenced {
			if count := unreferenced[f.WorkspaceID]; count != 0 {
				unreferenced[f.WorkspaceID]++
				return
			}
			if shown[f.Class] < 50 {
				unreferenced[f.WorkspaceID] = 1
			}
		}
		if (f.Kind == "plan-log" || f.Kind == "apply-log") && f.Unreadable == "" {
			hasMissingPhaseLog = true
		}
		if shown[f.Class] < 50 {
			result.Findings = append(result.Findings, f)
			shown[f.Class]++
		}
	}

	isolation := sql.LevelRepeatableRead
	if opts.live {
		isolation = sql.LevelReadCommitted
	}
	started := false
	var scopeErr, scanErr error
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		started = true
		if scopeErr = opts.validateScope(tx); scopeErr != nil {
			return scopeErr
		}
		configLimit := max(v2routes.LargeBodyLimits()["PUT /api/v2/configuration-versions/:id/upload"], 512<<20)
		var deepSealer storage.Sealer
		if opts.deep {
			deepSealer = sealer
		}
		scanErr = storageverify.CheckExpected(ctx, tx, store, opts.scope, runtask.ProtectedPlanDeliveryEnabled(), opts.live, deepSealer, int(configLimit), report)
		if scanErr == nil && opts.scope.Includes("state", "state-publication") {
			scanErr = storageverify.CheckStateObjects(ctx, tx, store, opts.scope, opts.live, sealer, report)
		}
		if scanErr == nil && opts.scope.Includes("held") {
			scanErr = storageverify.CheckHeld(ctx, tx, opts.scope, time.Now(), report)
		}
		return scanErr
	}, &sql.TxOptions{ReadOnly: true, Isolation: isolation})
	if !started {
		_, _ = fmt.Fprintln(stderr, "storage verify: could not start the read-only database transaction")
		return 2
	}
	if scopeErr != nil {
		_, _ = fmt.Fprintf(stderr, "storage verify: %v.\n", scopeErr)
		return 2
	}
	result.Complete = err == nil
	if scanErr != nil {
		_, _ = fmt.Fprintln(stderr, "storage verify:", scanErr)
	} else if err != nil {
		_, _ = fmt.Fprintln(stderr, "storage verify: could not close the read-only database transaction")
	}
	if opts.json {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			_, _ = fmt.Fprintln(stderr, "storage verify: writing the JSON report:", err)
			return 3
		}
	} else {
		printStorageReport(stdout, result, unreferenced, hasMissingPhaseLog)
	}
	if !result.Complete {
		return 3
	}
	failOn := opts.failOn
	if failOn == nil {
		failOn = defaultFailOn
	}
	for class := range failOn {
		if result.Counts[class] != 0 {
			return 1
		}
	}
	return 0
}

func printStorageReport(out io.Writer, result verificationReport, unreferenced map[string]int, hasMissingPhaseLog bool) {
	if result.Complete {
		_, _ = fmt.Fprintln(out, "Storage check complete.")
	} else {
		_, _ = fmt.Fprintln(out, "Storage check incomplete.")
	}
	for _, class := range verificationClasses {
		_, _ = fmt.Fprintf(out, "%s: %d\n", class, result.Counts[class])
	}
	for _, class := range verificationClasses {
		shown := 0
		for _, f := range result.Findings {
			if f.Class != class {
				continue
			}
			shown++
			switch class {
			case storageverify.Held:
				age := "unknown"
				if f.Age != nil {
					age = f.Age.String()
				}
				_, _ = fmt.Fprintf(out, "  %s %s organization=%s workspace=%q row=%s holder=%q age=%s\n",
					f.Class, f.Kind, f.OrganizationID, f.WorkspaceID, f.RowID, f.Holder, age)
				continue
			case storageverify.Unreferenced:
				count := unreferenced[f.WorkspaceID]
				_, _ = fmt.Fprintf(out, "  %s state organization=%s workspace=%q objects=%d\n", class, f.OrganizationID, f.WorkspaceID, count)
				shown += count - 1
				continue
			}
			_, _ = fmt.Fprintf(out, "  %s %s organization=%s workspace=%q row=%s key=%q",
				f.Class, f.Kind, f.OrganizationID, f.WorkspaceID, f.RowID, f.Key)
			if f.Unreadable != "" {
				_, _ = fmt.Fprintf(out, " unreadable=%s", f.Unreadable)
			}
			if f.Age != nil {
				_, _ = fmt.Fprintf(out, " age=%s", *f.Age)
			}
			if f.Unopened {
				_, _ = fmt.Fprint(out, " unopened")
			}
			if f.Detail != "" {
				_, _ = fmt.Fprint(out, " ", f.Detail)
			}
			_, _ = fmt.Fprintln(out)
		}
		if result.Counts[class] > shown {
			_, _ = fmt.Fprintf(out, "%s: showing %d of %d findings\n", class, shown, result.Counts[class])
		}
	}
	if hasMissingPhaseLog {
		_, _ = fmt.Fprintln(out, "A run phase that produced no output has no stored log.")
	}
}
