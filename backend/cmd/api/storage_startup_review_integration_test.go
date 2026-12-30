// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestStartupExpectedObjectSample(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_storage_sample_", nil)
	require.NoError(t, testschema.Ensure(db))

	t.Run("unfinished uploads", func(t *testing.T) {
		f := newStorageRows(t, db)
		pending := &models.ConfigurationVersion{
			WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusPending,
		}
		createVerifyRow(t, db, pending, &pending.ID)

		playbook := f.playbook(t, nil)
		item := &models.WorkItem{
			OrganizationID: f.org.ID, ProjectID: &f.project.ID, PlaybookID: &playbook.ID,
			Status: models.WorkItemStatusRunning, Attempt: 1, PlaybookSnapshotSequence: 1,
		}
		createVerifyRow(t, db, item, &item.ID)
		upload := &models.PlaybookSnapshotUpload{
			ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: item.ID, Attempt: 1, Sequence: 1,
			Commit: "storage", SizeBytes: 1, SHA256: hex.EncodeToString(storageDigest[:]),
		}
		createVerifyRow(t, db, upload, &upload.ID)

		keys, skipped, err := storageverify.NewestExpectedObjects(t.Context(), db, false)
		require.NoError(t, err)
		require.Empty(t, skipped)
		require.Empty(t, keys)
	})

	t.Run("multipart kept state", func(t *testing.T) {
		f := newStorageRows(t, db)
		var want []string
		for i := range 6 {
			row := &models.KeptState{
				OrganizationID: f.org.ID, WorkspaceID: f.workspace.ID, RunID: fmt.Sprintf("run-storage-%d", i),
				Attempt: 1, Digest: storageDigest[:], SizeBytes: 1 << 30, Parts: 128,
				Reason: "storage-start", Status: models.KeptStateKept,
				CreatedAt: time.Now().Add(-time.Duration(i) * time.Hour),
			}
			createVerifyRow(t, db, row, &row.ID)
			if i < 5 {
				want = append(want, models.KeptStatePartKey(f.workspace.ID, row.ID, 0))
			}
		}

		keys, skipped, err := storageverify.NewestExpectedObjects(t.Context(), db, false)
		require.NoError(t, err)
		require.Empty(t, skipped)
		require.Equal(t, len(want), len(keys), "number of sampled keys")
		require.Equal(t, want, keys)
	})

	t.Run("runs from before the artifact table", func(t *testing.T) {
		f := newStorageRows(t, db)
		now := time.Now()
		old := f.run(t, func(run *models.Run) { run.PlanCompletedAt = &now })
		sample := func() []string {
			keys, skipped, err := storageverify.NewestExpectedObjects(t.Context(), db, false)
			require.NoError(t, err)
			require.Empty(t, skipped)
			return keys
		}
		require.Equal(t, []string{models.RunPlanFileKey(old.ID)}, sample())

		artifact := f.plan(t, nil)
		require.Equal(t, []string{artifact.ObjectKey()}, sample(), "a saved plan of the artifact table is enough")
	})

	t.Run("a table that does not answer", func(t *testing.T) {
		f := newStorageRows(t, db)
		f.state(t, 1)
		config := &models.ConfigurationVersion{
			WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusUploaded,
		}
		createVerifyRow(t, db, config, &config.ID)
		lockTables(t, db, "state_versions")

		keys, skipped, err := storageverify.NewestExpectedObjects(t.Context(), db, false)
		require.NoError(t, err)
		require.Equal(t, []string{"state"}, skipped)
		require.Equal(t, []string{config.TarballKey()}, keys, "the other kinds decide")
	})

	t.Run("no table answers", func(t *testing.T) {
		lockTables(t, db, "state_versions", "kept_states", "configuration_versions", "runner_plan_artifacts", "runs",
			"playbook_snapshot_uploads", "ansible_playbooks", "module_versions", "provider_versions",
			"provider_platforms", "cache_entries", "state_publications")

		started := time.Now()
		keys, skipped, err := storageverify.NewestExpectedObjects(t.Context(), db, false)
		require.NoError(t, err)
		require.Empty(t, keys)
		require.Len(t, skipped, 16)
		require.Less(t, time.Since(started), storageAttemptTimeout-5*time.Second, "an attempt has time left for storage")
	})
}

// lockTables makes every query of the tables wait until the test ends.
func lockTables(t *testing.T, db *gorm.DB, tables ...string) {
	t.Helper()
	tx := db.Begin()
	require.NoError(t, tx.Error)
	t.Cleanup(func() { tx.Rollback() })
	require.NoError(t, tx.Exec("LOCK TABLE "+strings.Join(tables, ", ")+" IN ACCESS EXCLUSIVE MODE").Error)
}

// Each index for the startup sample serves its query in order. Its predicate has to follow from the
// query's filter, and a query that stops matching falls back to sorting the whole table.
func TestStartupSampleReadsItsIndexes(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_storage_index_", nil)
	require.NoError(t, testschema.Ensure(db))
	conn, err := db.DB()
	require.NoError(t, err)
	conn.SetMaxOpenConns(1) // the settings below hold for one session
	for _, setting := range []string{"enable_seqscan", "enable_sort", "enable_bitmapscan", "jit"} {
		require.NoError(t, db.Exec("SET "+setting+" = off").Error)
	}

	_, skipped, err := storageverify.NewestExpectedObjects(t.Context(), db, false)
	require.NoError(t, err)
	require.Empty(t, skipped)

	require.NoError(t, db.Exec("SELECT pg_stat_force_next_flush()").Error)
	var unused []string
	require.NoError(t, db.Raw(`SELECT indexrelname FROM pg_stat_user_indexes
		WHERE indexrelname LIKE '%\_newest' AND idx_scan = 0`).Scan(&unused).Error)
	require.Empty(t, unused)
	var indexes int
	require.NoError(t, db.Raw(`SELECT count(*) FROM pg_stat_user_indexes WHERE indexrelname LIKE '%\_newest'`).Scan(&indexes).Error)
	require.Equal(t, 6, indexes)
}

// The sign-in is logged once, and a failure when it is new: not at each attempt.
func TestStartupAzureLogsAcrossRetries(t *testing.T) {
	db := dbtest.Throwaway(t, "sw_storage_retry_", nil)
	require.NoError(t, testschema.Ensure(db))

	var listings atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch listings.Add(1) {
		case 1, 2:
			w.Header().Set("X-Ms-Error-Code", "ContainerNotFound")
			w.WriteHeader(http.StatusNotFound)
			return
		case 3:
			w.Header().Set("X-Ms-Error-Code", "AuthenticationFailed")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, "<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>")
	}))
	t.Cleanup(server.Close)
	original := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = original })

	t.Setenv("STORAGE_BACKEND", "azure")
	t.Setenv("STORAGE_AZURE_ENDPOINT", server.URL)
	t.Setenv("STORAGE_AZURE_ACCOUNT", "testaccount")
	t.Setenv("STORAGE_BUCKET", "testcontainer")
	t.Setenv("STORAGE_AZURE_ACCOUNT_KEY", "dGVzdA==")
	var log bytes.Buffer
	logger.InitWithOptions(logger.Options{Output: &log})
	t.Cleanup(func() { logger.Init("") })

	_, err := openStorage(t.Context(), db, objectstore.ConfigFromEnv(), time.Minute)
	require.NoError(t, err)
	require.EqualValues(t, 4, listings.Load())
	require.Equal(t, 1, strings.Count(log.String(), "Azure storage sign-in"))

	var failures []string
	for line := range strings.Lines(log.String()) {
		if strings.Contains(line, "Opening API storage: ") {
			failures = append(failures, line)
		}
	}
	require.Len(t, failures, 2, "one line for each new cause:\n%s", &log)
	require.Contains(t, failures[0], causeMissing)
	require.Contains(t, failures[0], "code=ContainerNotFound")
	require.Regexp(t, `Trying again for up to \d+ seconds`, failures[0])
	require.Contains(t, failures[1], causeSignIn)
	require.Contains(t, failures[1], "code=AuthenticationFailed")
	require.NotContains(t, log.String(), "dGVzdA==")

	// Without a window there is no second attempt, and the caller reports the error.
	listings.Store(0)
	log.Reset()
	_, err = openStorage(t.Context(), db, objectstore.ConfigFromEnv(), 0)
	require.ErrorContains(t, err, causeMissing)
	require.NotContains(t, log.String(), "Trying again")
}
