// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestStorageRecoverStateRefusals(t *testing.T) {
	f := newVerifyFixture(t)
	current := f.saveState(t, 1)
	newer := f.putUnboundState(t, restoreState(3))
	divergent := f.putUnboundState(t, []byte(`{"version":4,"lineage":"another","serial":3}`))
	older := f.recoverReservation(t, restoreState(0))
	kept := models.KeptStatePartKey(f.workspace.ID, uuid.New(), 0)
	require.NoError(t, f.store.Put(t.Context(), kept, []byte("kept")))
	disposed := &models.StateObjectDisposal{StateVersionID: "sv-" + uuid.NewString()[:16], WorkspaceID: f.workspace.ID, Version: 10}
	require.NoError(t, f.db.Create(disposed).Error)
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(&models.StateObjectDisposal{}, "state_version_id = ?", disposed.StateVersionID).Error)
	})
	require.NoError(t, f.store.Put(t.Context(), disposed.ObjectKey(), restoreState(4)))
	other := newVerifyFixture(t)
	otherKey := models.StateObjectKey(other.workspace.ID, 2)
	require.NoError(t, f.store.Put(t.Context(), otherKey, restoreState(2)))

	t.Run("changed version", func(t *testing.T) {
		f.assertRecoveryRefused(t, newer.Key(), "none", "current version changed")
	})
	for _, hold := range []struct{ kind, message string }{
		{"manual-lock", "manual lock"},
		{"state-lock", "state lock"},
		{"apply-attempt", "unsettled apply attempt"},
		{"run-apply", "held by a run's apply"},
	} {
		t.Run(hold.kind, func(t *testing.T) {
			seedVerifyHold(t, f, hold.kind, time.Now(), time.Now().Add(time.Hour))
			f.assertRecoveryRefused(t, newer.Key(), current.ID, hold.message)
		})
	}
	for _, test := range []struct{ name, key, reason string }{
		{"different lineage", divergent.Key(), "no matching current state lineage"},
		{"lower serial", older.ObjectKey(), "serial is not higher"},
		{"kept part", kept, "object key is not a candidate"},
		{"disposal", disposed.ObjectKey(), "state version or disposal"},
		{"bound version", current.ObjectKey(), "state version or disposal"},
		{"other workspace", otherKey, "object key is not a candidate"},
		{"missing object", models.StateObjectKey(f.workspace.ID, 99), "object was not found"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.assertRecoveryRefused(t, test.key, current.ID, test.reason)
		})
	}
	t.Run("reservation mismatch", func(t *testing.T) {
		require.NoError(t, f.store.Put(t.Context(), older.ObjectKey(), restoreState(9)))
		f.assertRecoveryRefused(t, older.ObjectKey(), current.ID, "does not match its reservation")
	})
}

func (f verifyFixture) assertRecoveryRefused(t *testing.T, key, expectCurrent, reason string) {
	t.Helper()
	opts := recoveryOptions{workspace: f.workspace.ID, apply: true, object: key, expectCurrent: expectCurrent, operator: "restore"}
	exit, out, diagnostics := f.recover(t, f.store, opts)
	require.Equal(t, 1, exit, diagnostics)
	require.Empty(t, out)
	require.Contains(t, diagnostics, "recovery refused")
	require.Contains(t, diagnostics, reason)
	var n int64
	require.NoError(t, f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&n).Error)
	require.EqualValues(t, 1, n)
}

func TestStorageRecoverStateRefusesConcurrentPush(t *testing.T) {
	f := newVerifyFixture(t)
	current := f.saveState(t, 1)
	staged := f.putUnboundState(t, restoreState(3))
	opts := recoveryOptions{workspace: f.workspace.ID, object: staged.Key()}
	exit, out, diagnostics := f.recover(t, f.store, opts)
	require.Equal(t, 0, exit, diagnostics)
	require.Contains(t, out, current.ID)
	opts.apply, opts.expectCurrent, opts.operator = true, current.ID, "restore"

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	waiting, release := make(chan struct{}), make(chan struct{})
	callbacks := f.db.Callback().Raw()
	require.NoError(t, callbacks.Before("gorm:raw").Register("restore:before_guard", func(tx *gorm.DB) {
		if tx.Statement.Context == ctx && strings.Contains(tx.Statement.SQL.String(), "pg_advisory_xact_lock(") {
			close(waiting)
			select {
			case <-release:
			case <-ctx.Done():
				_ = tx.AddError(ctx.Err())
			}
		}
	}))
	var stdout, stderr bytes.Buffer
	result := make(chan int, 1)
	go func() {
		result <- runStorageRecovery(ctx, f.db, f.store, f.sealer, opts, &stdout, &stderr)
	}()
	t.Cleanup(func() {
		<-result
		_ = callbacks.Remove("restore:before_guard")
	})
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("recovery did not reach the workspace guard")
	}
	push := f.saveState(t, 2)
	close(release)
	select {
	case code := <-result:
		result <- code
		require.Equal(t, 1, code, stderr.String())
		require.Contains(t, stderr.String(), "current version changed")
		require.Contains(t, stderr.String(), push.ID)
	case <-ctx.Done():
		t.Fatal("recovery did not return after the push committed")
	}
	latest, err := f.states.GetLatestState(t.Context(), f.workspace.ID)
	require.NoError(t, err)
	require.Equal(t, push.ID, latest.ID)
	var n int64
	require.NoError(t, f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID).Count(&n).Error)
	require.EqualValues(t, 2, n)
}

func TestStorageRecoverStateExport(t *testing.T) {
	f := newVerifyFixture(t)
	f.saveState(t, 1)
	raw := []byte("{\n  \"serial\": 3, \"lineage\": \"restore-fixture\", \"version\": 4\n}\n")
	staged := f.putUnboundState(t, raw)
	path := filepath.Join(t.TempDir(), "state.json")
	opts := recoveryOptions{workspace: f.workspace.ID, object: staged.Key(), output: path}
	exit, out, diagnostics := f.recover(t, f.store, opts)
	require.Equal(t, 0, exit, diagnostics)
	require.NotContains(t, out, string(raw))
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, body)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	const existing = "operator's file"
	require.NoError(t, os.WriteFile(path, []byte(existing), 0o600))
	exit, _, diagnostics = f.recover(t, f.store, opts)
	require.Equal(t, 1, exit, diagnostics)
	require.Contains(t, diagnostics, "creating the output file")
	body, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, existing, string(body))

	failed := filepath.Join(t.TempDir(), "failed.json")
	err = writeRecoveryExport(failed, func(w io.Writer) error {
		_, err := w.Write(raw[:8])
		require.NoError(t, err)
		return io.ErrShortWrite
	})
	require.ErrorIs(t, err, io.ErrShortWrite)
	_, err = os.Stat(failed)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestStorageRecoverStateReadFailure(t *testing.T) {
	f := newVerifyFixture(t)
	f.saveState(t, 1)
	staged := f.putUnboundState(t, restoreState(3))
	opts := recoveryOptions{workspace: f.workspace.ID, object: staged.Key()}
	exit, _, diagnostics := f.recover(t, deniedCandidateRead{f.store}, opts)
	require.Equal(t, 3, exit, diagnostics)
	require.Contains(t, diagnostics, "reading candidate")
}

type deniedCandidateRead struct{ storage.Client }

func (deniedCandidateRead) GetStream(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("access denied")
}

type statePutProbe struct {
	storage.Client
	beforePut func(string)
}

func (s statePutProbe) Put(ctx context.Context, key string, payload []byte) error {
	s.beforePut(key)
	return s.Client.Put(ctx, key, payload)
}

func TestStorageRecoverStateRefusesWriteIntent(t *testing.T) {
	f := newVerifyFixture(t)
	current := f.saveState(t, 1)
	store := statePutProbe{Client: f.store, beforePut: func(key string) {
		var intents []models.StatePublication
		require.NoError(t, f.db.Find(&intents, "workspace_id = ?", f.workspace.ID).Error)
		require.Len(t, intents, 1)
		require.Equal(t, key, intents[0].ObjectKey())
		require.Equal(t, models.StatePublicationOrdinaryWrite, intents[0].OwnerKind)
	}}
	writer := state.NewService(repository.NewStateVersionRepository(f.db), nil, nil, store, nil, f.sealer)
	staged, err := writer.StageState(t.Context(), f.workspace.ID, restoreState(3))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(&models.StatePublication{}, "id = ?", staged.PublicationID).Error)
	})
	before, err := f.store.List(t.Context(), "")
	require.NoError(t, err)
	t.Run("list", func(t *testing.T) {
		var late *state.StagedState
		live := liveVerifyStore{Client: f.store, beforeList: func(ctx context.Context) {
			var err error
			late, err = f.states.StageState(ctx, f.workspace.ID, restoreState(4))
			require.NoError(t, err)
			t.Cleanup(func() {
				require.NoError(t, f.states.PublishStaged(context.WithoutCancel(ctx), late, func(*gorm.DB) (bool, error) {
					return false, nil
				}))
			})
		}}
		exit, out, diagnostics := f.recover(t, live, recoveryOptions{workspace: f.workspace.ID})
		require.Equal(t, 0, exit, diagnostics)
		require.NotContains(t, out, staged.Key())
		require.NotNil(t, late)
		require.NotContains(t, out, late.Key())
	})
	t.Run("apply", func(t *testing.T) {
		f.assertRecoveryRefused(t, staged.Key(), current.ID, "write intent")
	})
	t.Run("strict verification", func(t *testing.T) {
		var report bytes.Buffer
		exit := runStorageVerification(t.Context(), f.db, f.store, &report, &report, f.sealer,
			verificationOptions{scope: storageverify.Scope{WorkspaceID: f.workspace.ID}, json: true})
		var got verificationReport
		require.NoError(t, json.Unmarshal(report.Bytes(), &got))
		require.Zero(t, exit, "%+v", got)
		require.Len(t, got.Findings, 1)
		require.Equal(t, staged.Key(), got.Findings[0].Key)
		require.Equal(t, "unreferenced", got.Findings[0].Class)
	})
	after, err := f.store.List(t.Context(), "")
	require.NoError(t, err)
	require.ElementsMatch(t, before, after)
}
