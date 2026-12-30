// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"gorm.io/gorm"
)

const recoverCommand = "storage recover-state"

type recoveryOptions struct {
	workspace, object, expectCurrent, operator, output string
	apply, allowDivergent                              bool
}

func runStorageRecover(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(recoverCommand, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var opts recoveryOptions
	flags.StringVar(&opts.workspace, "workspace", "", "workspace ID")
	flags.StringVar(&opts.object, "object", "", "key of the chosen state object")
	flags.StringVar(&opts.expectCurrent, "expect-current", "", "expected current state version ID or none")
	flags.StringVar(&opts.operator, "operator", "", "operator name for the audit event")
	flags.StringVar(&opts.output, "output", "", "new file for the decrypted state")
	flags.BoolVar(&opts.apply, "apply", false, "make the chosen state current")
	flags.BoolVar(&opts.allowDivergent, "allow-divergent", false, "allow a reconciled change of lineage or a serial that is not higher")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	opts.operator = strings.TrimSpace(opts.operator)
	switch {
	case flags.NArg() != 0 || strings.TrimSpace(opts.workspace) == "":
		_, _ = fmt.Fprintln(stderr, recoverCommand+": specify --workspace and only supported flags")
		return 2
	case opts.apply && opts.output != "":
		_, _ = fmt.Fprintln(stderr, recoverCommand+": choose either --apply or --output")
		return 2
	case opts.apply && (opts.object == "" || opts.expectCurrent == "" || opts.operator == ""):
		_, _ = fmt.Fprintln(stderr, recoverCommand+": --apply requires --object, --expect-current and --operator")
		return 2
	case !opts.apply && (opts.expectCurrent != "" || opts.operator != "" || opts.allowDivergent):
		_, _ = fmt.Fprintln(stderr, recoverCommand+": --expect-current, --operator and --allow-divergent require --apply")
		return 2
	case opts.output != "" && opts.object == "":
		_, _ = fmt.Fprintln(stderr, recoverCommand+": --output requires --object")
		return 2
	}

	return withStorage(recoverCommand, stderr, true, func(ctx context.Context, db *gorm.DB, store storage.Client, key *crypto.CryptoService) int {
		if opts.apply {
			// The recovery seals what it writes, so it holds the recorded active key like a server does.
			release, err := holdEncryptionKeys(ctx, db, key, "storage recover-state")
			if err != nil {
				return recoveryExit(fmt.Errorf("%w: %w", storageverify.ErrRecoveryRefused, err), stderr)
			}
			defer release()
		}
		return runStorageRecovery(ctx, db, store, key, opts, stdout, stderr)
	})
}

func runStorageRecovery(ctx context.Context, db *gorm.DB, store storage.Client, key *crypto.CryptoService,
	opts recoveryOptions, stdout, stderr io.Writer,
) int {
	recovery := storageverify.Recovery{DB: db, Store: store, Key: key}
	if opts.apply {
		version, err := recovery.Apply(ctx, opts.workspace, opts.object, opts.expectCurrent, opts.operator, opts.allowDivergent, audit.New(db))
		if err != nil {
			return recoveryExit(err, stderr)
		}
		_, err = fmt.Fprintf(stdout, "Recovered state version %s for workspace %s. Run a plan and review it before applying any changes.\n", version, opts.workspace)
		return recoveryExit(err, stderr)
	}

	var printErr error
	raw, err := recovery.Inspect(ctx, opts.workspace, opts.object, func(current *models.StateVersion) {
		if current == nil {
			_, printErr = fmt.Fprintln(stdout, "Current state version: none")
			return
		}
		serial := "unknown"
		if current.Serial != nil {
			serial = strconv.Itoa(*current.Serial)
		}
		_, printErr = fmt.Fprintf(stdout, "Current state version: %s serial=%s lineage=%q\n", current.ID, serial, current.Lineage)
	}, func(candidate storageverify.RecoveryCandidate) {
		if opts.output != "" || printErr != nil {
			return
		}
		reservation := ""
		if candidate.ReservationMatches != nil {
			reservation = fmt.Sprintf(" reservation-match=%t", *candidate.ReservationMatches)
		}
		_, printErr = fmt.Fprintf(stdout, "%s key=%q serial=%d lineage=%q size=%d modified=%s%s\n",
			candidate.Class, candidate.Key, candidate.Serial, candidate.Lineage, candidate.Size, candidate.Modified.UTC().Format(time.RFC3339), reservation)
	})
	if err != nil {
		return recoveryExit(err, stderr)
	}
	if printErr != nil {
		return recoveryExit(printErr, stderr)
	}
	if opts.output != "" {
		err := writeRecoveryExport(opts.output, func(w io.Writer) error {
			_, err := w.Write(raw)
			return err
		})
		return recoveryExit(err, stderr)
	}
	return 0
}

func recoveryExit(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	_, _ = fmt.Fprintln(stderr, recoverCommand+":", err)
	if errors.Is(err, storageverify.ErrRecoveryRefused) {
		return 1
	}
	return 3
}

func writeRecoveryExport(path string, write func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // The operator names the new file.
	if err != nil {
		return fmt.Errorf("%w: creating the output file: %w", storageverify.ErrRecoveryRefused, err)
	}
	writeErr := write(file)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("writing the output file: %w", errors.Join(err, os.Remove(path)))
	}
	return nil
}
