// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const (
	entryPointObserveSealing = "AUDIT_ROLES_OBSERVE_SEALING"
	workerSawOpenPool        = "Sealing worker observed the open runtime database pool"
)

// Hold the canceled batch in its query callback until main reaches the worker wait.
// The runtime pool must still accept a new query at that point.
func observeSealingShutdown(t *testing.T) func(*gorm.DB) {
	t.Helper()
	return func(db *gorm.DB) {
		pool, err := db.DB()
		if err != nil {
			t.Fatal(err)
		}
		waiting := make(chan struct{})
		onPlanOutputSealingWait = func() { close(waiting) }
		err = db.Callback().Query().After("gorm:query").Register("test:sealing_shutdown", func(tx *gorm.DB) {
			if tx.Statement.Table != "runs" || tx.Statement.Context.Err() == nil || !strings.Contains(tx.Statement.SQL.String(), "FOR UPDATE") {
				return
			}
			select {
			case <-waiting:
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := pool.PingContext(ctx); err != nil {
					t.Errorf("the runtime pool closed before the sealing worker returned: %v", err)
					return
				}
				fmt.Println(workerSawOpenPool)
			case <-time.After(5 * time.Second):
				t.Error("main did not reach its sealing worker wait")
			}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestPlanOutputSealingOnTheRuntimeLogin proves AC-07's worker and AC-11's stop: after a two-role
// migration the worker seals through the runtime login, and a stop signal ends it while a row it needs is
// held.
func TestPlanOutputSealingOnTheRuntimeLogin(t *testing.T) {
	t.Setenv("DEV_INSECURE_KEY", "1")
	f, name, env, admin := setupAuditRolesAPI(t)
	config, login := twoRoleConfig(t, f, name)
	db, err := repository.NewDatabase(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateDatabase(t.Context(), db, config, login, schema.Options{}); err != nil {
		t.Fatal(err)
	}
	closePool(db)
	// The run stands alone: its workspace does not matter here, so its foreign keys are not checked.
	const id = "run-sealing"
	if err := admin.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`SET LOCAL session_replication_role = 'replica'`).Error; err != nil {
			return err
		}
		return tx.Exec(`INSERT INTO runs (id, workspace_id, operation, status, plan_output) VALUES (?, 'ws-sealing', 'plan_only', 'planned', '{"format_version":"1.2"}')`, id).Error
	}); err != nil {
		t.Fatal(err)
	}
	sealed := func() (yes bool) {
		t.Helper()
		if err := admin.Raw(`SELECT plan_output->? IS NOT NULL FROM runs WHERE id = ?`, models.PlanOutputSealedKey, id).Scan(&yes).Error; err != nil {
			t.Fatal(err)
		}
		return yes
	}
	held := admin.Begin()
	defer held.Rollback()
	if err := held.Exec(`SELECT 1 FROM runs WHERE id = ? FOR UPDATE`, id).Error; err != nil {
		t.Fatal(err)
	}
	env[entryPointObserveSealing] = "1"
	p, out := startAPI(t, env)
	if p == nil {
		t.Fatalf("the API did not serve:\n%s", out)
	}
	waiting := func() (n int64) {
		t.Helper()
		if err := admin.Raw(`SELECT count(*) FROM pg_stat_activity WHERE usename = ? AND wait_event_type = 'Lock'`, config.User).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	for deadline := time.Now().Add(10 * time.Second); waiting() == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the sealing worker never waited for the held run")
		}
	}
	p.stop(t)
	out = p.output()
	stopped := strings.Index(out, "Sealing the plan output of earlier runs stopped with the API after 0 runs")
	closing := strings.Index(out, "Closing the API database pool")
	observed := strings.Index(out, workerSawOpenPool)
	if observed < 0 || stopped < observed || closing < stopped || strings.Contains(out, "did not stop in time") {
		t.Fatalf("the worker did not report cancellation before the API closed its pool:\n%s", out)
	}
	if sealed() {
		t.Error("the run was sealed under another transaction's lock")
	}
	if err := held.Rollback().Error; err != nil {
		t.Fatal(err)
	}

	delete(env, entryPointObserveSealing)
	p, out = startAPI(t, env)
	if p == nil {
		t.Fatalf("the API did not serve on restart:\n%s", out)
	}
	for deadline := time.Now().Add(10 * time.Second); !sealed() && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	p.stop(t)
	if !sealed() {
		t.Error("the runtime login did not seal the run")
	}
}
