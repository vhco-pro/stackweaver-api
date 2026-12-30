// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && storagemove

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/stretchr/testify/require"
)

// moveFixtureLimit is how long the script may take for one step.
const moveFixtureLimit = 10 * time.Minute

// moveSignals are the files through which e2e/compose/azure-storage-move.sh and this process wait
// for each other.
type moveSignals string

func (d moveSignals) set(t *testing.T, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(string(d), name), []byte(content), 0o600))
}

func (d moveSignals) isSet(name string) bool {
	_, err := os.Stat(filepath.Join(string(d), name))
	return err == nil
}

func (d moveSignals) wait(t *testing.T, name string) {
	t.Helper()
	require.Eventually(t, func() bool { return d.isSet(name) }, moveFixtureLimit, 50*time.Millisecond, "waiting for %s", name)
}

// TestStorageMoveFixture is the installation that e2e/compose/azure-storage-move.sh moves: a database
// that names objects of every kind, and the store that holds them. It stays until the script is
// done, writes to Garage while the first copy runs, and writes to Azure before the way back.
func TestStorageMoveFixture(t *testing.T) {
	signals := moveSignals(storageTestEnv(t, "AZURE_MOVE_DIR"))
	trustStorageEmulators(t)
	ctx := t.Context()

	f := newVerifyFixture(t)
	f.seedRunArtifacts(t, models.RunStatusApplied, "history", 0)
	f.seedPlaybook(t)
	f.seedRegistry(t)
	f.seedCache(t)

	garage, err := objectstore.Open(ctx, newS3Backend(t).config(t, storageTestEnv(t, "AZURE_MOVE_BUCKET"), nil))
	require.NoError(t, err)
	seeded, err := f.store.List(ctx, "")
	require.NoError(t, err)
	require.NotEmpty(t, seeded)
	for _, object := range seeded {
		body, err := f.store.Get(ctx, object.Key)
		require.NoError(t, err)
		require.NoError(t, garage.Put(ctx, object.Key, body))
	}
	// Names and sizes a copy can get wrong, and enough objects for the first copy to take a while.
	require.NoError(t, garage.Put(ctx, "move/empty", nil))
	require.NoError(t, garage.Put(ctx, "move/a name with spaces, é & +%25.txt", []byte("symbols")))
	require.NoError(t, garage.Put(ctx, "move/deleted during the copy", []byte("gone soon")))
	for i := range 400 {
		require.NoError(t, garage.Put(ctx, fmt.Sprintf("move/filler/%03d", i), fmt.Appendf(nil, "object %d", i)))
	}

	serial := 0
	save := func(store storage.Client) {
		serial++
		f.states = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db),
			repository.NewWorkspaceRepository(f.db), store, nil, f.sealer)
		f.saveState(t, serial)
		signals.set(t, "written", fmt.Sprint(serial))
	}
	save(garage)
	signals.set(t, "ready", "")

	for !signals.isSet("stop-writing") {
		save(garage)
		// The same size each time, so that only the content and the time tell.
		require.NoError(t, garage.Put(ctx, "move/overwritten", fmt.Appendf(nil, "%06d", serial)))
		time.Sleep(50 * time.Millisecond)
	}
	require.NoError(t, garage.Delete(ctx, "move/deleted during the copy"))
	signals.set(t, "stopped", "")

	signals.wait(t, "write-to-azure")
	azure, err := objectstore.Open(ctx, newAzureBackend(t).config(t, storageTestEnv(t, "AZURE_MOVE_CONTAINER"), nil))
	require.NoError(t, err)
	save(azure)
	require.NoError(t, azure.Delete(ctx, "move/empty"))
	signals.set(t, "written-to-azure", "")
	signals.wait(t, "done")
}
