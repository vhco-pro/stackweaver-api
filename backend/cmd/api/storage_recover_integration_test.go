// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestStorageRecoverStateCommandLists(t *testing.T) {
	f := newVerifyFixture(t)
	current := f.saveState(t, 1)
	key := models.StateObjectKey(f.workspace.ID, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/verify-test":
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			if r.URL.Query().Get("prefix") != models.WorkspaceStoragePrefix(f.workspace.ID)+"state/" {
				t.Errorf("unexpected list prefix %q", r.URL.Query().Get("prefix"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = fmt.Fprintf(w, "<ListBucketResult><Contents><Key>%s</Key><Size>58</Size><LastModified>2026-12-28T01:00:00Z</LastModified></Contents></ListBucketResult>", key)
		case r.Method == http.MethodGet && r.URL.Path == "/verify-test/"+key:
			_, _ = fmt.Fprint(w, `{"version":4,"serial":2,"lineage":"restore-fixture"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	configureStorageCommandTest(t, server)
	t.Setenv("DEV_INSECURE_KEY", "1")
	var out, diagnostics bytes.Buffer
	require.Equal(t, 0, runStorage([]string{"recover-state", "--workspace", f.workspace.ID}, &out, &diagnostics), diagnostics.String())
	require.Contains(t, out.String(), current.ID)
	require.Contains(t, out.String(), key)
	require.Contains(t, out.String(), "serial=2")
	latest, err := f.states.GetLatestState(t.Context(), f.workspace.ID)
	require.NoError(t, err)
	require.Equal(t, current.ID, latest.ID)
}

func TestStorageRecoverStateApply(t *testing.T) {
	audits := audittest.New(t)
	db, err := audits.Open(audits.CloneTemplate(), audittest.App)
	require.NoError(t, err)
	f := newVerifyFixtureOnDB(t, db)
	current := f.saveState(t, 1)
	raw := []byte("{\n  \"serial\": 3, \"lineage\": \"restore-fixture\", \"resources\": [], \"version\": 4\n}\n")
	reservation := f.recoverReservation(t, raw)

	dump := func() []storage.ObjectInfo {
		t.Helper()
		objects, err := f.store.List(t.Context(), models.WorkspaceStoragePrefix(f.workspace.ID))
		require.NoError(t, err)
		return objects
	}
	initialObjects := dump()
	opts := recoveryOptions{workspace: f.workspace.ID}
	exit, out, diagnostics := f.recover(t, f.store, opts)
	require.Equal(t, 0, exit, diagnostics)
	require.Contains(t, out, current.ID)
	require.Contains(t, out, "state-unfinalized")
	require.Contains(t, out, reservation.ObjectKey())
	require.Contains(t, out, "reservation-match=true")
	f.assertRecoveryRows(t, 1, 0, 0)
	require.ElementsMatch(t, initialObjects, dump())

	opts.apply, opts.object, opts.expectCurrent, opts.operator = true, reservation.ObjectKey(), current.ID, "Restore operator"
	callbacks := db.Callback().Raw()
	require.NoError(t, callbacks.Before("gorm:raw").Register("restore:fail_audit_insert", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "INSERT INTO "+(models.AuditLog{}).TableName()+" ") {
			_ = tx.AddError(errors.New("forced audit insert failure"))
		}
	}))
	exit, _, diagnostics = f.recover(t, f.store, opts)
	require.NoError(t, callbacks.Remove("restore:fail_audit_insert"))
	require.Equal(t, 3, exit, diagnostics)
	require.Contains(t, diagnostics, "recording the recovery audit event")
	f.assertRecoveryRows(t, 1, 0, 0)
	require.ElementsMatch(t, initialObjects, dump())

	exit, out, diagnostics = f.recover(t, f.store, opts)
	require.Equal(t, 0, exit, diagnostics)
	require.Contains(t, out, "Run a plan and review it")
	f.assertRecoveryRows(t, 2, 1, 1)
	latest, err := f.states.GetLatestState(t.Context(), f.workspace.ID)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, db.Delete(&models.StateVersion{}, "id = ?", latest.ID).Error)
		require.NoError(t, db.Delete(&models.StateObjectDisposal{}, "state_version_id = ?", latest.ID).Error)
	})
	require.NotEqual(t, current.ID, latest.ID)
	require.Equal(t, 3, *latest.Serial)
	require.NotEqual(t, reservation.ObjectKey(), latest.ObjectKey())
	require.Equal(t, raw, f.downloadRecoveredState(t, latest.ID))
	var source models.StateRecoverySource
	require.NoError(t, db.Take(&source, "source_key = ?", reservation.ObjectKey()).Error)
	require.Equal(t, f.workspace.ID, source.WorkspaceID)
	require.Equal(t, latest.ID, source.StateVersionID)
	cleanupVerifyRowBySource(t, db, source.SourceKey)
	var event models.AuditLog
	require.NoError(t, db.Take(&event, "organization_id = ? AND action = ?", f.org.ID, "state.recovered").Error)
	require.Equal(t, opts.operator, *event.ActorDisplay)
	require.Equal(t, reservation.ObjectKey(), event.Details["source_key"])
	require.EqualValues(t, 3, event.Details["serial"])
	require.Equal(t, latest.ID, *event.ResourceRef)
	require.Equal(t, f.workspace.ID, event.Details["workspace_id"])

	t.Run("activity omits source key", func(t *testing.T) {
		activities, total, err := repository.NewAuditLogRepository(db).ListActivity(t.Context(), repository.AuditLogFilters{
			OrganizationID: &f.org.ID, Action: "state.recovered",
		}, 10, 0)
		require.NoError(t, err)
		require.EqualValues(t, 1, total)
		require.Len(t, activities, 1)
		require.NotContains(t, activities[0].Details, "source_key")
		require.EqualValues(t, 3, activities[0].Details["serial"])
	})

	original, err := f.store.Get(t.Context(), reservation.ObjectKey())
	require.NoError(t, err)
	plain, err := f.sealer.DecryptAtRest(original, json.Valid)
	require.NoError(t, err)
	require.Equal(t, raw, plain)
	var report bytes.Buffer
	exit = verifyStorage(t.Context(), db, f.store, f.org.ID, &report, &report, f.sealer, false)
	require.Equal(t, 0, exit, report.String())
	require.Contains(t, report.String(), "state-unfinalized: 0\n")
	require.Contains(t, report.String(), "state-unseen: 0\n")
	require.Contains(t, report.String(), "unreferenced: 1\n")
	report.Reset()
	exit = runStorageVerification(t.Context(), db, f.store, &report, &report, f.sealer, verificationOptions{
		scope: storageverify.Scope{WorkspaceID: f.workspace.ID}, live: true,
		failOn: map[string]bool{storageverify.InFlight: true},
	})
	require.Equal(t, 0, exit, report.String())
	require.Contains(t, report.String(), "in-flight: 0\n")
	require.Contains(t, report.String(), "unreferenced: 1\n")

	opts.expectCurrent = latest.ID
	exit, _, diagnostics = f.recover(t, f.store, opts)
	require.Equal(t, 1, exit, diagnostics)
	require.Contains(t, diagnostics, "source of an earlier recovery")
	f.assertRecoveryRows(t, 2, 1, 1)
}

func TestStorageRecoverStateRequiresDivergenceApproval(t *testing.T) {
	audits := audittest.New(t)
	db, err := audits.Open(audits.CloneTemplate(), audittest.App)
	require.NoError(t, err)
	f := newVerifyFixtureOnDB(t, db)
	current := f.saveState(t, 3)
	key := models.PublishedStateObjectKey(f.workspace.ID, uuid.New())
	f.putSealed(t, key, []byte(`{"version":4,"serial":1,"lineage":"reconciled"}`))
	opts := recoveryOptions{
		workspace: f.workspace.ID, object: key, expectCurrent: current.ID,
		apply: true, operator: "restore",
	}
	exit, _, diagnostics := f.recover(t, f.store, opts)
	require.Equal(t, 1, exit, diagnostics)
	require.Contains(t, diagnostics, "--allow-divergent")
	f.assertRecoveryRows(t, 1, 0, 0)

	opts.allowDivergent = true
	exit, _, diagnostics = f.recover(t, f.store, opts)
	require.Equal(t, 0, exit, diagnostics)
	latest, err := f.states.GetLatestState(t.Context(), f.workspace.ID)
	require.NoError(t, err)
	require.NotEqual(t, current.ID, latest.ID)
	require.Equal(t, "reconciled", latest.Lineage)
	require.Equal(t, 1, *latest.Serial)
	f.assertRecoveryRows(t, 2, 1, 1)
	for _, live := range []bool{false, true} {
		t.Run(fmt.Sprintf("publication_scope_live=%t", live), func(t *testing.T) {
			var report bytes.Buffer
			exit := runStorageVerification(t.Context(), db, f.store, &report, &report, f.sealer, verificationOptions{
				scope: storageverify.Scope{WorkspaceID: f.workspace.ID, Kinds: map[string]bool{"state-publication": true}},
				live:  live, failOn: map[string]bool{storageverify.Unreferenced: true},
			})
			require.Zero(t, exit, report.String())
			require.NotContains(t, report.String(), key)
		})
	}
}

func cleanupVerifyRowBySource(t *testing.T, db *gorm.DB, sourceKey string) {
	t.Helper()
	t.Cleanup(func() {
		require.NoError(t, db.Delete(&models.StateRecoverySource{}, "source_key = ?", sourceKey).Error)
	})
}

func (f verifyFixture) recover(t *testing.T, store storage.Client, opts recoveryOptions) (int, string, string) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	exit := runStorageRecovery(t.Context(), f.db, store, f.sealer, opts, &out, &diagnostics)
	return exit, out.String(), diagnostics.String()
}

func (f verifyFixture) recoverReservation(t *testing.T, raw []byte) *models.StatePublication {
	t.Helper()
	staged := f.putUnboundState(t, raw)
	digest := sha256.Sum256(raw)
	row := &models.StatePublication{
		ID: staged.PublicationID, WorkspaceID: f.workspace.ID, OwnerKind: "runner", OwnerID: uuid.New(),
		Digest: digest[:], EvidenceDigest: make([]byte, 32), Size: int64(len(raw)),
	}
	createVerifyRow(t, f.db, row, &row.ID)
	return row
}

func (f verifyFixture) assertRecoveryRows(t *testing.T, versions, sources, events int64) {
	t.Helper()
	for _, check := range []struct {
		query *gorm.DB
		want  int64
	}{
		{f.db.Model(&models.StateVersion{}).Where("workspace_id = ?", f.workspace.ID), versions},
		{f.db.Model(&models.StateRecoverySource{}).Where("workspace_id = ?", f.workspace.ID), sources},
		{f.db.Model(&models.AuditLog{}).Where("organization_id = ? AND action = ?", f.org.ID, "state.recovered"), events},
	} {
		var n int64
		require.NoError(t, check.query.Count(&n).Error)
		require.Equal(t, check.want, n)
	}
}

func (f verifyFixture) downloadRecoveredState(t *testing.T, stateID string) []byte {
	t.Helper()
	user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@example.invalid"}
	createVerifyRow(t, f.db, user, &user.ID)
	member := &models.OrganizationMember{OrganizationID: f.org.ID, UserID: user.ID}
	createVerifyRow(t, f.db, member, &member.ID)
	owners := &models.Team{OrganizationID: f.org.ID, Name: "owners"}
	createVerifyRow(t, f.db, owners, &owners.ID)
	owner := &models.TeamMember{TeamID: owners.ID, UserID: user.ID}
	createVerifyRow(t, f.db, owner, &owner.ID)

	projects := repository.NewProjectRepository(f.db)
	handler := terraform.NewStateVersionHandlerV2(repository.NewStateVersionRepository(f.db), repository.NewWorkspaceRepository(f.db),
		projects, auth.NewService(repository.NewUserRepository(f.db)),
		rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), projects),
		f.states, f.store, nil, nil)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", user.ID) })
	router.GET("/state-versions/:id/download", handler.Download)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/state-versions/"+stateID+"/download", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return rec.Body.Bytes()
}
