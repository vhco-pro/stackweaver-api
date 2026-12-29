// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestStorageCommands runs the storage commands on the real stores. The database is its own, so that
// it can hold no row at all: only then might a command create a bucket, as the API does.
func TestStorageCommands(t *testing.T) {
	trustStorageEmulators(t)
	db := dbtest.Throwaway(t, "sw_storage_cmd_", &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	require.NoError(t, testschema.Ensure(db))
	pg, err := pgx.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	require.NoError(t, db.Raw("SELECT current_database()").Scan(&pg.Database).Error)
	configureStorageCommandDatabase(t, pg)
	t.Setenv("ENCRYPTION_KEY", strings.Repeat("01", 32)) // the key of newVerifyFixtureOnDB

	for _, backend := range []storageBackend{newS3Backend(t), newAzureBackend(t)} {
		t.Run(backend.name, func(t *testing.T) {
			testStorageCommandsRead(t, db, backend)
			testStorageCommandsRefuse(t, db, backend)
		})
	}
	t.Run("azure without key or identity", func(t *testing.T) {
		backend := newAzureBackend(t)
		name := backend.create(t)
		backend.config(t, name, map[string]string{"STORAGE_AZURE_ACCOUNT_KEY": ""})
		identity := []string{"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST"}
		for _, variable := range identity {
			t.Setenv(variable, "")
		}
		for _, message := range refuseStorageCommands(t, "azure", causeSignIn, name) {
			for _, variable := range identity {
				require.Contains(t, message, variable)
			}
		}
	})
	t.Run("unknown backend", func(t *testing.T) {
		newS3Backend(t).config(t, "container", map[string]string{"STORAGE_BACKEND": "gcs"})
		exit, out, diagnostics := runStorageCommand("verify")
		require.Equal(t, 2, exit)
		require.Empty(t, out)
		require.Contains(t, diagnostics, "STORAGE_BACKEND")
	})
}

// testStorageCommandsRead covers a store the commands can open, whatever it holds.
func testStorageCommandsRead(t *testing.T, db *gorm.DB, backend storageBackend) {
	t.Run("no rows", func(t *testing.T) {
		backend.config(t, backend.create(t), nil)
		exit, out, diagnostics := runStorageCommand("verify", "--deep", "--json")
		require.Equal(t, 0, exit, diagnostics)
		require.True(t, decodeStorageReport(t, out).Complete)
	})
	t.Run("the right storage", func(t *testing.T) {
		f := newVerifyFixtureOnDB(t, db)
		client := f.useStorage(t, backend.config(t, backend.create(t), nil))
		current := f.saveState(t, 1)

		exit, out, diagnostics := runStorageCommand("verify", "--deep", "--json")
		require.Equal(t, 0, exit, "%s\n%s", out, diagnostics)
		report := decodeStorageReport(t, out)
		require.True(t, report.Complete)
		require.Empty(t, report.Findings)

		// A newer state that the database does not know, as after a restore of an older backup.
		newer, err := f.sealer.EncryptAtRest(restoreState(2))
		require.NoError(t, err)
		require.NoError(t, client.Put(t.Context(), models.StateObjectKey(f.workspace.ID, 2), newer))
		exit, out, diagnostics = runStorageCommand("recover-state", "--workspace", f.workspace.ID)
		require.Equal(t, 0, exit, diagnostics)
		require.Contains(t, out, current.ID)
		require.Contains(t, out, "serial=2", "the command opens the state it lists")
	})
	// The API refuses to start here. An operator examines it with these commands.
	t.Run("storage that lost its objects", func(t *testing.T) {
		f := newVerifyFixtureOnDB(t, db)
		backend.config(t, backend.create(t), nil)
		lost := f.saveState(t, 1) // its object goes to the fixture's memory store

		exit, out, diagnostics := runStorageCommand("verify", "--json")
		require.Equal(t, 1, exit, diagnostics)
		assertStorageJSON(t, strings.NewReader(out), lost.ObjectKey())
		require.NotContains(t, diagnostics, causeMismatch)

		exit, out, diagnostics = runStorageCommand("recover-state", "--workspace", f.workspace.ID)
		require.Equal(t, 0, exit, diagnostics)
		require.Contains(t, out, lost.ID)
		require.NotContains(t, diagnostics, causeMismatch)
	})
}

func testStorageCommandsRefuse(t *testing.T, db *gorm.DB, backend storageBackend) {
	missing := func(t *testing.T) {
		t.Helper()
		name := backend.newName(t)
		backend.config(t, name, nil)
		refuseStorageCommands(t, backend.name, causeMissing, name)
		if backend.exists(t, name) {
			t.Error("a command created the container")
		}
	}
	t.Run("no container, no rows", missing)
	t.Run("no container, one row", func(t *testing.T) {
		newStorageRows(t, db).state(t, 1)
		missing(t)
	})
	t.Run("closed port", func(t *testing.T) {
		listener := listenLoopback(t)
		address := listener.Addr().String()
		require.NoError(t, listener.Close())
		backend.at(t, address, "container")
		refuseStorageCommands(t, backend.name, causeUnreachable, address)
	})
	t.Run("everything forbidden", func(t *testing.T) {
		address := newForbiddenStorage(t, backend, "AuthorizationPermissionMismatch", false)
		backend.at(t, address, "container")
		refuseStorageCommands(t, backend.name, causeAccessDenied, address)
	})
	t.Run("wrong key", func(t *testing.T) {
		name := backend.create(t)
		backend.config(t, name, backend.wrongKey)
		for _, message := range refuseStorageCommands(t, backend.name, backend.wrongKeyCause, name) {
			require.Contains(t, message, "key", "the message names the key as a possible reason")
		}
	})
}

// useStorage makes the fixture's states write to a real store and returns its client.
func (f *verifyFixture) useStorage(t *testing.T, cfg objectstore.Config) storage.Client {
	t.Helper()
	client, err := objectstore.Open(t.Context(), cfg)
	require.NoError(t, err)
	f.states = state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db),
		repository.NewWorkspaceRepository(f.db), client, nil, f.sealer)
	return client
}

func runStorageCommand(args ...string) (exit int, stdout, stderr string) {
	var out, diagnostics bytes.Buffer
	exit = runStorage(args, &out, &diagnostics)
	return exit, out.String(), diagnostics.String()
}

// refuseStorageCommands runs both commands on the storage of the environment and returns what each
// says: one line with this cause and no other, the backend and the given address or container.
func refuseStorageCommands(t *testing.T, backend, cause, names string) []string {
	t.Helper()
	var messages []string
	for _, command := range [][]string{
		{"verify", "--json"},
		{"recover-state", "--workspace", "ws-storage-command"},
	} {
		exit, out, message := runStorageCommand(command...)
		require.Equal(t, 2, exit, message)
		require.Empty(t, out)
		require.True(t, strings.HasPrefix(message, "storage "+command[0]+": "), message)
		require.Equal(t, 1, strings.Count(message, "\n"), "the cause is one line: %q", message)
		for _, c := range storageCauses {
			require.Equal(t, c == cause, strings.Contains(message, c), "want the cause %q alone in %q", cause, message)
		}
		require.Contains(t, message, names)
		require.Contains(t, message, backend)
		for _, name := range []string{"STORAGE_SECRET_KEY", "STORAGE_AZURE_ACCOUNT_KEY"} {
			if secret := os.Getenv(name); secret != "" {
				require.NotContains(t, message, secret)
			}
		}
		messages = append(messages, message)
	}
	return messages
}

func decodeStorageReport(t *testing.T, out string) verificationReport {
	t.Helper()
	var report verificationReport
	require.NoError(t, json.Unmarshal([]byte(out), &report), out)
	return report
}
