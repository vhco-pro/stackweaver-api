// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/logbuffer"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

type verifyFixture struct {
	db        *gorm.DB
	store     *storagetest.Memory
	artifacts storage.Client
	sealer    *crypto.CryptoService
	org       *models.Organization
	project   *models.Project
	workspace *models.Workspace
	states    *state.Service
}

func newVerifyFixture(t *testing.T) verifyFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	require.NotEmpty(t, dsn)
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	require.NoError(t, err)
	require.NoError(t, testschema.Ensure(db))
	return newVerifyFixtureOnDB(t, db)
}

func newVerifyFixtureOnDB(t *testing.T, db *gorm.DB) verifyFixture {
	t.Helper()
	org := &models.Organization{Name: "restore-check-" + uuid.NewString()}
	project := &models.Project{Name: "restore"}
	ws := &models.Workspace{Name: "restore"}
	createVerifyRow(t, db, org, &org.ID)
	project.OrganizationID = org.ID
	createVerifyRow(t, db, project, &project.ID)
	ws.ProjectID = project.ID
	createVerifyRow(t, db, ws, &ws.ID)
	store := storagetest.NewMemory()
	sealer, err := crypto.NewCryptoService(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	artifacts := storage.NewSealed(store, sealer, storage.ArtifactSealRules()...)
	states := state.NewService(repository.NewStateVersionRepository(db), repository.NewStateLockRepository(db), repository.NewWorkspaceRepository(db), store, nil, sealer)
	return verifyFixture{db: db, store: store, artifacts: artifacts, sealer: sealer, org: org, project: project, workspace: ws, states: states}
}

func createVerifyRow[ID comparable](t *testing.T, db *gorm.DB, row any, id *ID) {
	t.Helper()
	require.NoError(t, db.Create(row).Error)
	cleanupVerifyRow(t, db, row, *id)
}

func cleanupVerifyRow[ID comparable](t *testing.T, db *gorm.DB, row any, id ID) {
	t.Helper()
	t.Cleanup(func() {
		if err := db.Unscoped().Where("id = ?", id).Delete(row).Error; err != nil {
			t.Errorf("removing %T %v: %v", row, id, err)
		}
	})
}

func (f verifyFixture) saveState(t *testing.T, serial int) *models.StateVersion {
	t.Helper()
	version, err := f.states.SaveState(t.Context(), f.workspace.ID, map[string]any{
		"version": 4, "serial": float64(serial), "lineage": "restore-fixture", "resources": []any{},
	}, nil, "", "")
	require.NoError(t, err)
	t.Cleanup(func() {
		assertDB := require.New(t)
		assertDB.NoError(f.db.Where("id = ?", version.ID).Delete(&models.StateVersion{}).Error)
		assertDB.NoError(f.db.Where("state_version_id = ?", version.ID).Delete(&models.StateObjectDisposal{}).Error)
	})
	return version
}

func verifyStorage(ctx context.Context, db *gorm.DB, store storage.Client, orgID uuid.UUID, stdout, stderr io.Writer, sealer storage.Sealer, live bool) int {
	return runStorageVerification(ctx, db, store, stdout, stderr, sealer, verificationOptions{
		scope: storageverify.Scope{OrganizationID: orgID}, deep: sealer != nil, live: live,
	})
}

func (f verifyFixture) run(t *testing.T, store storage.Client) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	exit := verifyStorage(t.Context(), f.db, store, f.org.ID, &stdout, &stderr, nil, false)
	return exit, stdout.String(), stderr.String()
}

type verifyMissingCase struct {
	name, class, row, key string
	exit                  int
}

func (f verifyFixture) checkMissing(t *testing.T, fixtures []verifyMissingCase) {
	t.Helper()
	code, out, errOut := f.run(t, f.store)
	require.Equal(t, 0, code, "healthy report:\n%s\n%s", out, errOut)
	require.Empty(t, errOut)
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			ctx := t.Context()
			body, err := f.store.Get(ctx, fixture.key)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.store.Put(ctx, fixture.key, body)) })
			require.NoError(t, f.store.Delete(ctx, fixture.key))
			code, out, errOut := f.run(t, f.store)
			require.Equal(t, fixture.exit, code, "%s\n%s", out, errOut)
			require.Empty(t, errOut)
			var findings []string
			for line := range strings.SplitSeq(out, "\n") {
				if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "  unreferenced ") {
					findings = append(findings, line)
				}
			}
			require.Len(t, findings, 1, "%s", out)
			require.Contains(t, findings[0], fixture.class)
			require.Contains(t, findings[0], fixture.row)
			require.Contains(t, findings[0], fixture.key)
		})
	}
}

func TestStorageVerifyStateVersions(t *testing.T) {
	f := newVerifyFixture(t)
	older, newest := f.saveState(t, 1), f.saveState(t, 2)
	// Retained workspaces still have recoverable state and must be checked.
	dbtest.Retain(t, f.db, f.workspace, f.project, f.org)
	f.checkMissing(t, []verifyMissingCase{
		{"newest", "state-lost", newest.ID, newest.ObjectKey(), 1},
		{"older", "history", older.ID, older.ObjectKey(), 0},
	})
}

func TestStorageVerifyReportsUnopenedState(t *testing.T) {
	f := newVerifyFixture(t)
	version := f.saveState(t, 1)
	require.NoError(t, f.db.Delete(&models.StateVersion{}, "id = ?", version.ID).Error)
	require.NoError(t, f.db.Delete(&models.StateObjectDisposal{}, "state_version_id = ?", version.ID).Error)
	_, err := f.store.Stat(t.Context(), version.ObjectKey())
	require.NoError(t, err)

	code, out, errOut := f.run(t, f.store)
	require.Equal(t, 1, code, "%s\n%s", out, errOut)
	require.Empty(t, errOut)
	require.Contains(t, out, "state-unseen: 1\n")
	require.Contains(t, out, fmt.Sprintf("key=%q unopened", version.ObjectKey()))
}

func TestStorageVerifyKeptStateParts(t *testing.T) {
	f := newVerifyFixture(t)
	parts := []string{"first part", "second part"}
	digest := sha256.Sum256([]byte(strings.Join(parts, "")))
	row := &models.KeptState{
		OrganizationID: f.org.ID, WorkspaceID: f.workspace.ID, RunID: "run-kept",
		Attempt: 1, Digest: digest[:], SizeBytes: int64(len(strings.Join(parts, ""))),
		Parts: len(parts), Status: models.KeptStateKept,
	}
	createVerifyRow(t, f.db, row, &row.ID)
	receiving := *row
	receiving.ID, receiving.Status = uuid.Nil, models.KeptStateReceiving
	createVerifyRow(t, f.db, &receiving, &receiving.ID)
	for part, body := range parts {
		f.putSealed(t, models.KeptStatePartKey(row.WorkspaceID, row.ID, part), []byte(body))
	}
	f.checkMissing(t, []verifyMissingCase{
		{"second part", "state-lost kept-state-part", row.ID.String(), models.KeptStatePartKey(row.WorkspaceID, row.ID, 1), 1},
	})

	t.Run("deleted by operator", func(t *testing.T) {
		ctx := t.Context()
		repo := repository.NewKeptStateRepository(f.db)
		require.NoError(t, repo.DeleteKept(ctx, row.ID, f.workspace.ID, f.project.ID, nil))
		for part := range parts {
			require.NoError(t, f.store.Delete(ctx, models.KeptStatePartKey(row.WorkspaceID, row.ID, part)))
		}
		for _, sealer := range []storage.Sealer{nil, f.sealer} {
			var out, diagnostics bytes.Buffer
			code := verifyStorage(ctx, f.db, f.store, f.org.ID, &out, &diagnostics, sealer, false)
			require.Zero(t, code, "%s\n%s", &out, &diagnostics)
			require.Empty(t, diagnostics.String())
			require.NotContains(t, out.String(), row.ID.String())
		}
	})
}

func TestStorageVerifyExplainsAbsentPhaseLogs(t *testing.T) {
	f := newVerifyFixture(t)
	started := time.Now()
	run := &models.Run{
		WorkspaceID: f.workspace.ID, Status: models.RunStatusErrored,
		Operation: models.RunOperationPlanOnly, StartedAt: &started,
	}
	createVerifyRow(t, f.db, run, &run.ID)
	require.NoError(t, f.store.Put(t.Context(), models.RunLogKey(run.ID, "plan"), nil))

	code, out, errOut := f.run(t, f.store)
	require.Zero(t, code, "%s\n%s", out, errOut)
	require.Empty(t, errOut)
	require.Contains(t, out, "history: 1")
	require.Contains(t, out, models.RunLogKey(run.ID, "plan"))
	require.Contains(t, out, "A run phase that produced no output has no stored log.")
}

func TestStorageVerifyReferencedArtifacts(t *testing.T) {
	f := newVerifyFixture(t)
	active := f.seedRunArtifacts(t, models.RunStatusApplying, "blocked", 1)
	ended := f.seedRunArtifacts(t, models.RunStatusApplied, "history", 0)

	// A run canceled before it started and a pending configuration have no log or archive.
	pending := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID}
	createVerifyRow(t, f.db, pending, &pending.ID)
	stopped := &models.Run{
		WorkspaceID: f.workspace.ID, ConfigurationVersionID: &pending.ID,
		Status: models.RunStatusCancelled, Operation: models.RunOperationPlanOnly,
	}
	createVerifyRow(t, f.db, stopped, &stopped.ID)

	fixtures := append(active, ended...)
	fixtures = append(fixtures, f.seedPlaybook(t))
	fixtures = append(fixtures, f.seedRegistry(t)...)
	fixtures = append(fixtures, f.seedCache(t))
	f.checkMissing(t, fixtures)
}

// A plan with a read-only lock file reads the captured source beside the prepared archive, so both
// are checked. A version that waits for its preparation has only the source.
func TestStorageVerifyPreparationSources(t *testing.T) {
	f := newVerifyFixture(t)
	archive := verifyTarball(t)
	seed := func(status models.RunStatus, version models.ConfigurationVersionStatus) (string, string) {
		cv := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID, Status: version}
		createVerifyRow(t, f.db, cv, &cv.ID)
		if version == models.ConfigurationVersionStatusUploaded {
			cv.ArchiveKey = models.ConfigurationCaptureKey(cv.ID, uuid.NewString())
			require.NoError(t, f.db.Model(cv).Update("archive_key", cv.ArchiveKey).Error)
			f.putSealed(t, cv.ArchiveKey, archive)
		}
		run := &models.Run{WorkspaceID: f.workspace.ID, ConfigurationVersionID: &cv.ID, Status: status, Operation: models.RunOperationPlanOnly}
		createVerifyRow(t, f.db, run, &run.ID)
		prep := &models.Preparation{ConfigurationVersionID: &cv.ID, SourceArchiveKey: models.ConfigurationCaptureKey(cv.ID, uuid.NewString())}
		createVerifyRow(t, f.db, prep, &prep.ID)
		f.putSealed(t, prep.SourceArchiveKey, archive)
		return prep.ID, prep.SourceArchiveKey
	}
	waiting, waitingKey := seed(models.RunStatusPending, models.ConfigurationVersionStatusFetching)
	planned, plannedKey := seed(models.RunStatusPlanned, models.ConfigurationVersionStatusUploaded)
	ended, endedKey := seed(models.RunStatusCancelled, models.ConfigurationVersionStatusUploaded)
	f.checkMissing(t, []verifyMissingCase{
		{"waiting", "blocked preparation-source", waiting, waitingKey, 1},
		{"planned", "blocked preparation-source", planned, plannedKey, 1},
		{"ended", "history preparation-source", ended, endedKey, 0},
	})
}

func TestStorageVerifyPinnedPlaybookSnapshot(t *testing.T) {
	f := newVerifyFixture(t)
	conn := &models.VCSConnection{OrganizationID: f.org.ID, Provider: models.VCSProviderGitHub}
	createVerifyRow(t, f.db, conn, &conn.ID)
	playbook := &models.AnsiblePlaybook{
		ProjectID: f.project.ID, Name: "pinned", VCSConnectionID: &conn.ID,
		VCSRepository: "fixture/playbooks", VCSBranch: "main", PlaybookPath: "site.yml",
	}
	createVerifyRow(t, f.db, playbook, &playbook.ID)
	inventory := &models.AnsibleInventory{OrganizationID: f.org.ID, ProjectID: &f.project.ID, Name: "pinned"}
	createVerifyRow(t, f.db, inventory, &inventory.ID)

	archive := verifyTarball(t)
	digest := sha256.Sum256(archive)
	capture := func(sequence int64) *models.PlaybookSnapshotUpload {
		now := time.Now()
		upload := &models.PlaybookSnapshotUpload{
			ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: runnercontract.WorkItemPrefix + uuid.NewString(),
			Attempt: 1, Sequence: sequence, Commit: fmt.Sprint(sequence),
			SizeBytes: int64(len(archive)), SHA256: hex.EncodeToString(digest[:]), StoredAt: &now,
		}
		createVerifyRow(t, f.db, upload, &upload.ID)
		f.putSealed(t, ansible.PlaybookCaptureKey(playbook.ID, upload.ID), archive)
		require.NoError(t, f.db.Model(playbook).Updates(map[string]any{
			"published_snapshot_id": upload.ID, "published_snapshot_sequence": sequence,
			"published_snapshot_source": playbook.SnapshotSource(),
		}).Error)
		return upload
	}
	pinned := capture(1)
	job := &models.AnsibleJob{
		ProjectID: f.project.ID, PlaybookID: &playbook.ID, InventoryID: inventory.ID,
		Status: models.AnsibleJobStatusPending, PlaybookSnapshotUploadID: &pinned.ID,
		PlaybookSnapshotSource: playbook.SnapshotSource(),
	}
	published := capture(2)
	require.NotEqual(t, pinned.ID, published.ID)
	require.True(t, ansible.JobSnapshotUsable(job, playbook, pinned))
	for _, fromWorkItem := range []bool{false, true} {
		t.Run(fmt.Sprintf("from_work_item=%t", fromWorkItem), func(t *testing.T) {
			job := *job
			if fromWorkItem {
				item := &models.WorkItem{
					ID: pinned.WorkItemID, Kind: models.WorkItemPlaybookSnapshot,
					OrganizationID: f.org.ID, ProjectID: &f.project.ID, PlaybookID: &playbook.ID,
					Status: models.WorkItemStatusCompleted, PlaybookSnapshotSequence: pinned.Sequence,
					PlaybookSnapshotUploadID: &pinned.ID, PlaybookSnapshotSource: playbook.SnapshotSource(),
				}
				createVerifyRow(t, f.db, item, &item.ID)
				job.PlaybookSnapshotUploadID, job.PlaybookCaptureWorkItemID = nil, item.ID
			}
			createVerifyRow(t, f.db, &job, &job.ID)
			key := ansible.PlaybookCaptureKey(playbook.ID, pinned.ID)
			f.putSealed(t, key, archive)
			f.checkMissing(t, []verifyMissingCase{{"unfinished job", "blocked playbook-snapshot", pinned.ID.String(), key, 1}})
			require.NoError(t, f.db.Model(&job).Update("status", models.AnsibleJobStatusSuccessful).Error)
			f.checkMissing(t, []verifyMissingCase{{"finished job", "history playbook-snapshot", pinned.ID.String(), key, 0}})
		})
	}
}

func (f verifyFixture) newRunner(t *testing.T) (*models.Runner, *handlers.RunnerAgentHandler, *gin.Engine) {
	t.Helper()
	pool := &models.AgentPool{OrganizationID: f.org.ID, Name: uuid.NewString(), Kind: models.AgentPoolKindCustomer}
	createVerifyRow(t, f.db, pool, &pool.ID)
	runner := &models.Runner{
		OrganizationID: &f.org.ID, AgentPoolID: &pool.ID, Kind: models.AgentPoolKindCustomer, Name: uuid.NewString(),
		Status: models.RunnerStatusBusy,
	}
	createVerifyRow(t, f.db, runner, &runner.ID)
	handler := handlers.NewRunnerAgentHandlerWithRepos(repository.NewRunnerRepository(f.db),
		repository.NewRunnerJobExecutionRepository(f.db), repository.NewAgentPoolRepository(f.db),
		nil, nil, nil, nil, nil, nil, nil, nil, f.sealer, nil, f.artifacts, f.db)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set(middleware.CallingRunnerKey, runner) })
	return runner, handler, router
}

func verifyUpload(t *testing.T, router *gin.Engine, method, path string, body []byte, headers map[string]string, status int) {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, path, bytes.NewReader(body))
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, status, response.Code, response.Body.String())
}

func (f verifyFixture) seedRunArtifacts(t *testing.T, status models.RunStatus, class string, exit int) []verifyMissingCase {
	t.Helper()
	ctx := t.Context()
	cv := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID}
	createVerifyRow(t, f.db, cv, &cv.ID)
	h := terraform.NewConfigurationVersionHandlerV2(repository.NewConfigurationVersionRepository(f.db), nil, nil, f.artifacts, nil)
	router := gin.New()
	router.PUT("/:id", h.Upload)
	archive := verifyTarball(t)
	req := httptest.NewRequestWithContext(ctx, http.MethodPut, "/"+cv.ID+"?token="+cv.UploadToken, bytes.NewReader(archive))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	runner, handler, uploads := f.newRunner(t)
	now := time.Now()
	run := &models.Run{
		WorkspaceID: f.workspace.ID, ConfigurationVersionID: &cv.ID,
		Status: models.RunStatusPlanning, Operation: models.RunOperationPlanAndApply, Attempt: 1,
		AgentPoolID: runner.AgentPoolID, RunnerID: &runner.ID, ClaimedPhase: "plan", PhaseAttempt: 1,
		DispatchedAt: &now, StartedAt: &now,
	}
	createVerifyRow(t, f.db, run, &run.ID)
	runs := repository.NewRunRepository(f.db)
	input := &models.RunnerPlanInput{RunID: run.ID, Attempt: 1, WorkspaceID: f.workspace.ID}
	require.NoError(t, runs.RecordRunnerPlanInput(ctx, run, input))
	cleanupVerifyRow(t, f.db, input, input.ID)
	uploads.POST("/jobs/:id/plan-modules", handler.UploadPlanModules)
	uploads.POST("/jobs/:id/plan", handler.UploadPlan)
	uploads.POST("/jobs/:id/complete", func(c *gin.Context) {
		c.Set(middleware.JobPrincipalKey, apikey.JobPrincipal{
			JobID: run.ID, Kind: models.JobTypeTofuRun, RunnerID: runner.ID, Attempt: 1,
		})
		handler.JobComplete(c)
	})
	planBytes := []byte("PK saved plan")
	modules := sha256.Sum256(archive)
	digest := hex.EncodeToString(modules[:])
	jobPath := "/jobs/" + run.ID
	verifyUpload(t, uploads, http.MethodPost, jobPath+"/plan-modules", archive, nil, http.StatusOK)
	verifyUpload(t, uploads, http.MethodPost, jobPath+"/plan", planBytes,
		map[string]string{runnercontract.PlanModulesHeader: digest}, http.StatusOK)
	artifact, found, err := runs.RunnerPlanArtifact(ctx, run.ID, 1)
	require.NoError(t, err)
	require.True(t, found)
	cleanupVerifyRow(t, f.db, &artifact, artifact.ID)
	modulesKey := models.PlanModulesObjectKey(run.ID, artifact.Attempt, digest)
	verifyUpload(t, uploads, http.MethodPost, jobPath+"/complete",
		fmt.Appendf(nil, `{"runner_id":%q,"status":"completed","phase":"plan","attempt":1,"plan_json":"{}"}`, runner.ID.String()),
		map[string]string{"Content-Type": "application/json"}, http.StatusOK)
	require.NoError(t, f.db.First(run, "id = ?", run.ID).Error)
	require.NotEmpty(t, run.PlanJSONDigest)
	require.NoError(t, f.db.Model(run).Updates(map[string]any{
		"status": status, "attempt": 2, "apply_started_at": now,
	}).Error)

	// A historical run uses the fixed key. Its original writer has been replaced by artifact publication.
	legacy := &models.Run{
		WorkspaceID: f.workspace.ID, Status: status, Operation: models.RunOperationPlanAndApply,
		StartedAt: &now, PlanCompletedAt: &now, ApplyStartedAt: &now,
	}
	createVerifyRow(t, f.db, legacy, &legacy.ID)
	legacyKey := models.RunPlanFileKey(legacy.ID)
	f.putSealed(t, legacyKey, planBytes)

	cases := []verifyMissingCase{
		{class + "-configuration", class, cv.ID, cv.TarballKey(), exit},
		{class + "-saved-plan", class, artifact.ID.String(), artifact.ObjectKey(), exit},
		{class + "-modules", class, artifact.ID.String(), modulesKey, exit},
		{class + "-fixed-plan", class, legacy.ID, legacyKey, exit},
	}
	if status.IsFinal() {
		key := models.RunPrivatePlanJSONKey(run.ID, run.PlanJSONDigest)
		for _, id := range []string{run.ID, legacy.ID} {
			for _, phase := range []string{"plan", "apply"} {
				require.NoError(t, logbuffer.AppendStorageLog(ctx, f.store, id, phase, "fixture output"))
				require.NoError(t, logbuffer.FinalizeStorageLog(ctx, f.store, id, phase))
			}
		}
		// A partial apply log satisfies the same lookup as a final log.
		finalApply, partialApply := models.RunLogKey(run.ID, "apply"), models.RunPartialLogKey(run.ID, "apply")
		body, err := f.store.Get(ctx, finalApply)
		require.NoError(t, err)
		require.NoError(t, f.store.Put(ctx, partialApply, body))
		require.NoError(t, f.store.Delete(ctx, finalApply))
		cases = append(cases,
			verifyMissingCase{"private-plan", "history", run.ID, key, 0},
			verifyMissingCase{"phase-log", "history", run.ID, models.RunLogKey(run.ID, "plan"), 0},
		)
	}
	return cases
}

func (f verifyFixture) seedPlaybook(t *testing.T) verifyMissingCase {
	t.Helper()
	playbook := &models.AnsiblePlaybook{ProjectID: f.project.ID, Name: "captured"}
	createVerifyRow(t, f.db, playbook, &playbook.ID)
	runner, handler, uploads := f.newRunner(t)
	rt := ansible.NewWorkItemRuntime(f.db, nil, nil)
	handler.SetWorkItems(rt)
	item := &models.WorkItem{
		ID: runnercontract.WorkItemPrefix + uuid.NewString(), Kind: models.WorkItemPlaybookSnapshot,
		OrganizationID: f.org.ID, ProjectID: &f.project.ID, PlaybookID: &playbook.ID,
		RunnerID: &runner.ID, AgentPoolID: runner.AgentPoolID, Attempt: 1, Status: models.WorkItemStatusRunning,
		PlaybookSnapshotSequence: 1,
	}
	createVerifyRow(t, f.db, item, &item.ID)
	uploads.POST("/:id/snapshot", handler.UploadSnapshot)
	archive := verifyTarball(t)
	verifyUpload(t, uploads, http.MethodPost, "/"+item.ID+"/snapshot", archive,
		map[string]string{runnercontract.HeaderSnapshotCommit: "fixture"}, http.StatusOK)
	require.NoError(t, f.db.First(item, "id = ?", item.ID).Error)
	require.NotNil(t, item.PlaybookSnapshotUploadID)
	upload := &models.PlaybookSnapshotUpload{}
	require.NoError(t, f.db.First(upload, "id = ?", *item.PlaybookSnapshotUploadID).Error)
	cleanupVerifyRow(t, f.db, upload, upload.ID)
	status, err := rt.FinishedStatus(t.Context(), item, models.WorkItemStatusCompleted, "", nil)
	require.NoError(t, err)
	require.Equal(t, models.WorkItemStatusCompleted, status)
	require.NoError(t, f.db.First(playbook, "id = ?", playbook.ID).Error)
	require.Equal(t, &upload.ID, playbook.PublishedSnapshotID)
	key := ansible.PlaybookCaptureKey(playbook.ID, upload.ID)

	incomplete := &models.PlaybookSnapshotUpload{
		ID: uuid.New(), PlaybookID: playbook.ID, WorkItemID: "restore-fixture", Attempt: 1, Sequence: 2,
		Commit: "next", SizeBytes: int64(len(archive)), SHA256: upload.SHA256,
	}
	createVerifyRow(t, f.db, incomplete, &incomplete.ID)
	return verifyMissingCase{"published-snapshot", "blocked", upload.ID.String(), key, 1}
}

func (f verifyFixture) seedRegistry(t *testing.T) []verifyMissingCase {
	t.Helper()
	ctx := t.Context()
	module := &models.Module{OrganizationID: f.org.ID, Name: "fixture", Provider: "test"}
	createVerifyRow(t, f.db, module, &module.ID)
	publisher := registry.NewModulePublisher(repository.NewModuleRepository(f.db), repository.NewModuleVersionRepository(f.db),
		repository.NewOrganizationRepository(f.db), nil, f.store)
	archive := verifyTarball(t)
	mv, err := publisher.PublishVersionFromTarball(ctx, module.ID, "1.0.0", bytes.NewReader(archive), int64(len(archive)))
	require.NoError(t, err)
	cleanupVerifyRow(t, f.db, mv, mv.ID)

	version, platform := f.publishProvider(t)
	prefix := "providers/" + f.org.Name + "/fixture/"

	// Obsolete files pending removal have no published reference.
	disposal := &models.ObjectDisposal{OrganizationID: &f.org.ID, Target: prefix + "obsolete", SizeBytes: 42, NextAttemptAt: time.Now().Add(time.Hour)}
	createVerifyRow(t, f.db, disposal, &disposal.ID)
	return []verifyMissingCase{
		{"module-archive", "registry", mv.ID.String(), mv.TarballPath, 1},
		{"provider-binary", "registry", platform.ID.String(), platform.BinaryPath, 1},
		{"provider-checksums", "registry", version.ID.String(), version.ShasumsPath, 1},
		{"provider-signature", "registry", version.ID.String(), version.ShasumsSigPath, 1},
	}
}

func (f verifyFixture) publishProvider(t *testing.T) (models.ProviderVersion, models.ProviderPlatform) {
	t.Helper()
	user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@example.invalid"}
	createVerifyRow(t, f.db, user, &user.ID)
	team := &models.Team{OrganizationID: f.org.ID, Name: "owners"}
	createVerifyRow(t, f.db, team, &team.ID)
	member := &models.TeamMember{TeamID: team.ID, UserID: user.ID}
	createVerifyRow(t, f.db, member, &member.ID)
	provider := &models.Provider{OrganizationID: f.org.ID, Name: "fixture", Namespace: f.org.Name}
	createVerifyRow(t, f.db, provider, &provider.ID)
	signer, err := openpgp.NewEntity("Fixture", "", "fixture@example.invalid", nil)
	require.NoError(t, err)
	var publicKey bytes.Buffer
	armored, err := armor.Encode(&publicKey, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	require.NoError(t, signer.Serialize(armored))
	require.NoError(t, armored.Close())
	key := &models.GPGKey{OrganizationID: f.org.ID, KeyID: signer.PrimaryKey.KeyIdString(), ASCIIArmor: publicKey.String(), CreatedBy: user.ID}
	createVerifyRow(t, f.db, key, &key.ID)

	const filename = "provider.zip"
	// The smallest valid zip: an end-of-central-directory record and nothing else.
	binary := append([]byte("PK\x05\x06"), make([]byte, 18)...)
	shasums := fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(binary), filename)
	var signature bytes.Buffer
	require.NoError(t, openpgp.DetachSign(&signature, signer, bytes.NewReader(shasums), nil))
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, field := range []struct{ name, value string }{{"os", "linux"}, {"arch", "amd64"}, {"key_id", key.KeyID}} {
		require.NoError(t, form.WriteField(field.name, field.value))
	}
	for _, file := range []struct {
		field, name string
		body        []byte
	}{
		{"file", filename, binary}, {"shasums", "SHA256SUMS", shasums}, {"shasums_sig", "SHA256SUMS.sig", signature.Bytes()},
	} {
		part, err := form.CreateFormFile(file.field, file.name)
		require.NoError(t, err)
		_, err = part.Write(file.body)
		require.NoError(t, err)
	}
	require.NoError(t, form.Close())

	orgs := repository.NewOrganizationRepository(f.db)
	permissions := rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	handler := handlers.NewRegistryProviderPublishingHandler(repository.NewProviderRepository(f.db),
		repository.NewProviderVersionRepository(f.db), orgs, repository.NewGPGKeyRepository(f.db),
		auth.NewService(repository.NewUserRepository(f.db)), permissions, f.store)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID) })
	router.POST("/:name/:registry_name/:namespace/:provider_name/:version", handler.PublishProviderPlatform)
	path := "/" + f.org.Name + "/" + provider.RegistryName + "/" + provider.Namespace + "/" + provider.Name + "/1.0.0"
	verifyUpload(t, router, http.MethodPost, path, body.Bytes(),
		map[string]string{"Content-Type": form.FormDataContentType()}, http.StatusCreated)

	var version models.ProviderVersion
	require.NoError(t, f.db.First(&version, "provider_id = ? AND version = ?", provider.ID, "1.0.0").Error)
	cleanupVerifyRow(t, f.db, &version, version.ID)
	var platform models.ProviderPlatform
	require.NoError(t, f.db.First(&platform, "provider_version_id = ?", version.ID).Error)
	cleanupVerifyRow(t, f.db, &platform, platform.ID)
	return version, platform
}

func (f verifyFixture) seedCache(t *testing.T) verifyMissingCase {
	t.Helper()
	runner, h, uploads := f.newRunner(t)
	promotion := &models.CachePromotion{
		OrganizationID: f.org.ID, AgentPoolID: runner.AgentPoolID, RunnerID: runner.ID,
		JobKind: string(models.JobTypeTofuRun), JobID: "run-fixture", Status: models.CachePromotionPending,
		Entry: models.JSONB{"kind": "provider", "name": "fixture", "version": "1.0.0", "platform": "linux_amd64"},
	}
	createVerifyRow(t, f.db, promotion, &promotion.ID)
	uploads.PUT("/cache/:kind/:sha256", h.PutCacheEntry)
	body := []byte("cached item")
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	verifyUpload(t, uploads, http.MethodPut,
		"/cache/provider/"+digest+"?promotion="+promotion.ID.String()+"&name=fixture&version=1.0.0&platform=linux_amd64",
		body, nil, http.StatusCreated)
	var entry models.CacheEntry
	require.NoError(t, f.db.First(&entry, "agent_pool_id = ? AND sha256 = ?", runner.AgentPoolID, digest).Error)
	cleanupVerifyRow(t, f.db, &entry, entry.ID)
	return verifyMissingCase{"cache", "cache", entry.ID.String(), entry.ObjectKey(), 0}
}

func (f verifyFixture) putSealed(t *testing.T, key string, body []byte) {
	t.Helper()
	ciphertext, err := f.sealer.EncryptAtRest(body)
	require.NoError(t, err)
	require.NoError(t, f.store.Put(t.Context(), key, ciphertext))
}

func verifyTarball(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	content := []byte("output \"fixture\" { value = \"test\" }\n")
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "main.tf", Mode: 0o600, Size: int64(len(content))}))
	_, err := tw.Write(content)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}
