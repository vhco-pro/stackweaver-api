// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type liveVerifyStore struct {
	storage.Client
	beforePut  func(context.Context) error
	beforeStat func(context.Context, string) error
	beforeList func(context.Context)
	listedAt   time.Time
}

func (s liveVerifyStore) Put(ctx context.Context, key string, body []byte) error {
	if s.beforePut != nil {
		if err := s.beforePut(ctx); err != nil {
			return err
		}
	}
	return s.Client.Put(ctx, key, body)
}

func (s liveVerifyStore) Stat(ctx context.Context, key string) (storage.ObjectInfo, error) {
	if s.beforeStat != nil {
		if err := s.beforeStat(ctx, key); err != nil {
			return storage.ObjectInfo{}, err
		}
	}
	return s.Client.Stat(ctx, key)
}

func (s liveVerifyStore) ListPages(ctx context.Context, prefix string, visit func([]storage.ObjectInfo) error) error {
	if s.beforeList != nil {
		s.beforeList(ctx)
	}
	if s.listedAt.IsZero() {
		return s.Client.ListPages(ctx, prefix, visit)
	}
	return s.Client.ListPages(ctx, prefix, func(page []storage.ObjectInfo) error {
		for i := range page {
			page[i].LastModified = s.listedAt
		}
		return visit(page)
	})
}

func TestStorageVerifyLivePendingUpload(t *testing.T) {
	f := newVerifyFixture(t)
	cv := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID}
	createVerifyRow(t, f.db, cv, &cv.ID)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	atPut, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	writer := liveVerifyStore{Client: f.artifacts, beforePut: func(ctx context.Context) error {
		close(atPut)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	router := gin.New()
	handler := terraform.NewConfigurationVersionHandlerV2(repository.NewConfigurationVersionRepository(f.db), nil, nil, writer, nil)
	router.PUT("/:id", handler.Upload)
	request := httptest.NewRequestWithContext(ctx, http.MethodPut, "/"+cv.ID+"?token="+cv.UploadToken, bytes.NewReader(verifyTarball(t)))
	response := httptest.NewRecorder()
	go func() {
		defer close(done)
		router.ServeHTTP(response, request)
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-atPut:
	case <-done:
		t.Fatalf("configuration writer returned before Put, status %d", response.Code)
	case <-ctx.Done():
		t.Fatal("waiting for configuration writer to reach Put")
	}

	code, out, diagnostics := f.run(t, f.store)
	require.Zero(t, code, "%s\n%s", out, diagnostics)
	require.NotContains(t, out, cv.ID)
	var stdout, stderr bytes.Buffer
	code = verifyStorage(ctx, f.db, f.store, f.org.ID, &stdout, &stderr, nil, true)
	require.Zero(t, code, "%s\n%s", &stdout, &stderr)
	require.Contains(t, stdout.String(), "in-flight: 1")
	require.Contains(t, stdout.String(), "row="+cv.ID)
	require.Contains(t, stdout.String(), cv.TarballKey())

	close(release)
	<-done
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	stdout.Reset()
	stderr.Reset()
	code = verifyStorage(ctx, f.db, f.store, f.org.ID, &stdout, &stderr, nil, true)
	require.Zero(t, code, "%s\n%s", &stdout, &stderr)
	require.Contains(t, stdout.String(), "in-flight: 0")
}

func TestStorageVerifyLiveStateDeletion(t *testing.T) {
	for _, tc := range []struct {
		name      string
		deleteRow bool
		want      int
	}{
		{name: "object removed but fresh version remains", want: 1},
		{name: "version and object removed", deleteRow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifyFixture(t)
			version := f.saveState(t, 1)
			key := version.ObjectKey()
			var once sync.Once
			var removeErr error
			sawStat := false
			store := liveVerifyStore{Client: f.store, beforeStat: func(ctx context.Context, requested string) error {
				if requested != key {
					return nil
				}
				// Stat is reached only after the verifier has read the state version.
				once.Do(func() {
					sawStat = true
					if tc.deleteRow {
						removeErr = f.db.WithContext(ctx).Delete(&models.StateVersion{}, "id = ?", version.ID).Error
						if removeErr != nil {
							return
						}
					}
					removeErr = f.store.Delete(ctx, key)
				})
				return removeErr
			}}
			var stdout, stderr bytes.Buffer
			code := verifyStorage(t.Context(), f.db, store, f.org.ID, &stdout, &stderr, nil, true)
			require.True(t, sawStat)
			require.NoError(t, removeErr)
			require.Equal(t, tc.want, code, "%s\n%s", &stdout, &stderr)
			require.Empty(t, stderr.String())
			if tc.deleteRow {
				require.NotContains(t, stdout.String(), version.ID)
			} else {
				require.Contains(t, stdout.String(), "state-lost: 1")
				require.Contains(t, stdout.String(), "row="+version.ID)
			}
			require.Contains(t, stdout.String(), "in-flight: 0")
		})
	}
}

func TestStorageVerifyLiveStatePublication(t *testing.T) {
	f := newVerifyFixture(t)
	version := f.saveState(t, 1)
	now := time.Now()
	finalized := &models.StatePublication{
		ID: *version.PublicationID, WorkspaceID: f.workspace.ID, OwnerKind: "runner", OwnerID: uuid.New(),
		Digest: version.ObjectDigest, EvidenceDigest: make([]byte, 32), Size: version.Size,
		StateVersionID: &version.ID, StateVersion: version.Version, FinalizedAt: &now,
	}
	createVerifyRow(t, f.db, finalized, &finalized.ID)
	open := &models.StatePublication{
		ID: uuid.New(), WorkspaceID: f.workspace.ID, OwnerKind: "runner", OwnerID: uuid.New(),
		Digest: version.ObjectDigest, EvidenceDigest: make([]byte, 32), Size: version.Size,
		CreatedAt: now.Add(-time.Hour),
	}
	createVerifyRow(t, f.db, open, &open.ID)

	code, out, errOut := f.run(t, f.store)
	require.Zero(t, code, "%s\n%s", out, errOut)
	require.Empty(t, errOut)
	require.Contains(t, out, "in-flight: 0\n")

	var stdout, stderr bytes.Buffer
	code = verifyStorage(t.Context(), f.db, f.store, f.org.ID, &stdout, &stderr, nil, true)
	require.Zero(t, code, "%s\n%s", &stdout, &stderr)
	require.Empty(t, stderr.String())
	require.Contains(t, stdout.String(), "in-flight: 1\n")
	require.Contains(t, stdout.String(), "in-flight state-publication")
	require.Contains(t, stdout.String(), "row="+open.ID.String())
	require.Contains(t, stdout.String(), open.ObjectKey())
	require.Regexp(t, `(?m)^  in-flight state-publication .* age=1h[0-9ms]*$`, stdout.String())
	require.NotContains(t, stdout.String(), finalized.ID.String())
	require.Contains(t, out, "state-unfinalized: 0\n")
}

func TestStorageVerifyLivePublicationAcrossPasses(t *testing.T) {
	raw := restoreState(1)
	digest := sha256.Sum256(raw)
	for _, tc := range []struct {
		name    string
		addLate bool
	}{
		{"bucket pass only", true},
		{"both passes", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifyFixture(t)
			publication := &models.StatePublication{
				ID: uuid.New(), WorkspaceID: f.workspace.ID, OwnerKind: "runner", OwnerID: uuid.New(),
				Digest: digest[:], EvidenceDigest: make([]byte, 32), Size: int64(len(raw)),
			}
			opts := verificationOptions{
				scope: storageverify.Scope{WorkspaceID: f.workspace.ID}, live: true, json: true,
				failOn: map[string]bool{storageverify.InFlight: true},
			}
			store := liveVerifyStore{Client: f.store}
			addPublication := func(ctx context.Context) {
				createVerifyRow(t, f.db, publication, &publication.ID)
				require.NoError(t, f.store.Put(ctx, publication.ObjectKey(), raw))
			}
			if tc.addLate {
				// Pause after the row pass. Reserve and upload before listing this workspace.
				store.beforeList = addPublication
			} else {
				addPublication(t.Context())
			}
			var stdout, stderr bytes.Buffer
			code := runStorageVerification(t.Context(), f.db, store, &stdout, &stderr, nil, opts)
			require.Equal(t, 1, code, "%s\n%s", &stdout, &stderr)
			require.Empty(t, stderr.String())
			var report verificationReport
			require.NoError(t, json.Unmarshal(stdout.Bytes(), &report))
			require.True(t, report.Complete)
			require.Equal(t, 1, report.Counts["in-flight"])
			require.Len(t, report.Findings, 1)
			finding := report.Findings[0]
			require.Equal(t, "state-publication", finding.Kind)
			require.Equal(t, publication.ID.String(), finding.RowID)
			require.Equal(t, publication.ObjectKey(), finding.Key)
		})
	}
}

func TestStorageVerifyLiveStagedState(t *testing.T) {
	f := newVerifyFixture(t)
	f.saveState(t, 1)
	ctx := t.Context()
	staged := f.putUnboundState(t, restoreState(2))

	// Hold the writer here, after Put and before PublishStaged commits a version.
	var stdout, stderr bytes.Buffer
	code := verifyStorage(ctx, f.db, f.store, f.org.ID, &stdout, &stderr, f.sealer, true)
	require.Zero(t, code, "%s\n%s", &stdout, &stderr)
	require.Contains(t, stdout.String(), "in-flight: 1\n")
	require.Contains(t, stdout.String(), staged.Key())
	require.Contains(t, stdout.String(), "state-unseen: 0\n")
	require.Empty(t, stderr.String())

	stdout.Reset()
	code = verifyStorage(ctx, f.db, f.store, f.org.ID, &stdout, &stderr, f.sealer, false)
	require.Equal(t, 1, code, "%s\n%s", &stdout, &stderr)
	require.Contains(t, stdout.String(), "state-unseen: 1\n")
	require.Contains(t, stdout.String(), staged.Key())

	stdout.Reset()
	old := liveVerifyStore{Client: f.store, listedAt: time.Now().Add(-3 * time.Minute)}
	code = verifyStorage(ctx, f.db, old, f.org.ID, &stdout, &stderr, f.sealer, true)
	require.Equal(t, 1, code, "%s\n%s", &stdout, &stderr)
	require.Contains(t, stdout.String(), "state-unseen: 1\n")
	require.Contains(t, stdout.String(), staged.Key())
	require.Contains(t, stdout.String(), "in-flight: 0\n")
}

func TestStorageVerifyLiveRunnerFinalizesDuringBucketScan(t *testing.T) {
	f := newVerifyFixture(t)
	f.saveState(t, 1)
	ctx := t.Context()
	staged := f.putUnboundState(t, restoreState(2))
	reservation := &models.StatePublication{
		ID: staged.PublicationID, WorkspaceID: f.workspace.ID, OwnerKind: "runner", OwnerID: uuid.New(),
		Digest: staged.Digest, EvidenceDigest: make([]byte, 32), Size: staged.Size, CreatedAt: time.Now().Add(-time.Hour),
	}
	createVerifyRow(t, f.db, reservation, &reservation.ID)

	serial := 2
	version := &models.StateVersion{WorkspaceID: f.workspace.ID, Serial: &serial, Lineage: "restore-fixture"}
	staged.Bind(version)
	const name = "verify_test_finalize_publication"
	callback := f.db.Callback().Query()
	var once sync.Once
	finalized := false
	require.NoError(t, callback.Before("gorm:query").Register(name, func(tx *gorm.DB) {
		if tx.Statement.Table != "state_publications" {
			return
		}
		once.Do(func() {
			// This query follows the bucket pass's initial version and disposal lookups.
			err := f.db.Transaction(func(write *gorm.DB) error {
				if _, err := repository.NewStateVersionRepository(write).CreateNextVersion(version); err != nil {
					return err
				}
				return write.Model(reservation).Updates(map[string]any{
					"finalized_at": time.Now(), "state_version_id": version.ID, "state_version": version.Version,
				}).Error
			})
			if err != nil {
				_ = tx.AddError(err)
				return
			}
			finalized = true
		})
	}))
	defer func() { require.NoError(t, callback.Remove(name)) }()
	t.Cleanup(func() {
		require.NoError(t, f.db.Delete(reservation).Error)
		if finalized {
			require.NoError(t, f.db.Delete(version).Error)
			require.NoError(t, f.db.Delete(&models.StateObjectDisposal{}, "state_version_id = ?", version.ID).Error)
		}
	})

	// Keep the object outside the live write window so the catalogue recheck must find it.
	store := liveVerifyStore{Client: f.store, listedAt: time.Now().Add(-3 * time.Minute)}
	var stdout, stderr bytes.Buffer
	code := verifyStorage(ctx, f.db, store, f.org.ID, &stdout, &stderr, nil, true)
	require.True(t, finalized, "%s\n%s", &stdout, &stderr)
	require.Zero(t, code, "%s\n%s", &stdout, &stderr)
	require.Empty(t, stderr.String())
	require.Contains(t, stdout.String(), "state-unseen: 0\n")
	// The row pass may already have reported the reservation as in-flight.
	require.NotContains(t, stdout.String(), "  state-unseen ")
}
