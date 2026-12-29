// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/envfile"
	"github.com/stretchr/testify/require"
)

func TestStorageOutputUsesRestoreGlossary(t *testing.T) {
	f := newVerifyFixture(t)
	current := f.saveState(t, 1)
	require.NoError(t, f.store.Delete(t.Context(), current.ObjectKey()))
	candidate := f.putUnboundState(t, restoreState(2))
	seedVerifyHold(t, f, "state-lock", time.Now(), time.Now().Add(time.Hour))

	var report, diagnostics bytes.Buffer
	exit := verifyStorage(t.Context(), f.db, f.store, f.org.ID, &report, &diagnostics, f.sealer, false)
	require.Equal(t, 1, exit, diagnostics.String())
	require.Contains(t, report.String(), "state-lost: 1\n")
	require.Contains(t, report.String(), "state-unseen: 1\n")
	require.Contains(t, report.String(), "held: 1\n")
	require.Contains(t, report.String(), fmt.Sprintf("key=%q", current.ObjectKey()))
	require.Contains(t, report.String(), fmt.Sprintf("key=%q", candidate.Key()))

	opts := recoveryOptions{workspace: f.workspace.ID}
	exit, out, errOut := f.recover(t, f.store, opts)
	require.Equal(t, 0, exit, errOut)
	require.Contains(t, out, "Current state version: "+current.ID)
	require.Contains(t, out, fmt.Sprintf("state-unseen key=%q", candidate.Key()))

	opts.apply, opts.object, opts.expectCurrent, opts.operator = true, candidate.Key(), current.ID, "restore"
	exit, out, errOut = f.recover(t, f.store, opts)
	require.Equal(t, 1, exit, errOut)
	require.Empty(t, out)
	require.Contains(t, errOut, "recovery refused: workspace is held by a state lock")
}

func TestStorageRecoverStateRequiresKeyAndExplicitApply(t *testing.T) {
	t.Setenv(envfile.Var, "")
	t.Setenv("ENCRYPTION_KEY", "")
	t.Setenv("DEV_INSECURE_KEY", "")
	for _, test := range []struct {
		args []string
		msg  string
	}{
		{[]string{"--workspace", "ws-fixture"}, "requires the storage encryption key"},
		{[]string{"--workspace", "ws-fixture", "--apply", "--expect-current", "none", "--operator", "restore"}, "--apply requires --object"},
		{[]string{"--workspace", "ws-fixture", "--output", "state.json"}, "--output requires --object"},
		{[]string{"--workspace", "ws-fixture", "--expect-current", "none"}, "require --apply"},
	} {
		var out, diagnostics bytes.Buffer
		exit := runStorage(append([]string{"recover-state"}, test.args...), &out, &diagnostics)
		require.Equal(t, 2, exit, diagnostics.String())
		require.Empty(t, out.String())
		require.Contains(t, diagnostics.String(), test.msg)
	}
}
