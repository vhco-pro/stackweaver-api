// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// AUD-011 workspace by-ID mutation authorization matrix. The TFE-compatible by-ID
// routes DeleteByID (DELETE /workspaces/:id), SafeDeleteByID (POST
// /workspaces/:id/actions/safe-delete) and UpdateByID (PATCH /workspaces/:id)
// performed NO RBAC check, while their org+name twins (Update/Delete) gate on
// org-manage OR workspace-write. Any authenticated user - including JWT identities,
// which bypass the org wall - could delete or reconfigure (repoint VCS repo, change
// agent pool) any workspace by UUID. These tests drive the real handler + real
// rbac.Service + real Postgres and assert cross-tenant and unauthenticated callers
// are denied while a legitimate org member is allowed.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is
// strictly row-scoped (the DB may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestWorkspaceByIDAuthz

//go:build integration
// +build integration

package terraform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
	"gorm.io/gorm"
)

type workspaceUpdateRecorder struct {
	coreaudit.Recorder
	events []coreaudit.Event
}

func (r *workspaceUpdateRecorder) Record(_ context.Context, event coreaudit.Event) error {
	r.events = append(r.events, event)
	return nil
}

func (r *workspaceUpdateRecorder) WithTx(*gorm.DB) coreaudit.Recorder { return r }

func TestWorkspaceUpdateByIDRecordsDescription(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	for _, tc := range []struct{ name, description, attributes string }{
		{"DescriptionOnly", "audit check", `"description":"audit check"`},
		{"WithVCSSettings", "audit check with VCS", `"description":"audit check with VCS","vcs-repo":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &workspaceUpdateRecorder{}
			f.h.recorder = recorder
			body := `{"data":{"type":"workspaces","attributes":{` + tc.attributes + `}}}`
			for attempt := 1; attempt <= 2; attempt++ {
				response := wsAuthzRecord(t, f, http.MethodPatch, "/workspaces/"+f.workspaceID, body, f.owner.ID)
				if response.Code != http.StatusOK {
					t.Fatalf("description update %d: %d %s", attempt, response.Code, response.Body.String())
				}
				var stored models.Workspace
				if err := f.db.First(&stored, "id = ?", f.workspaceID).Error; err != nil {
					t.Fatal(err)
				}
				if stored.Description != tc.description {
					t.Fatalf("stored description = %q, want %q", stored.Description, tc.description)
				}
				if len(recorder.events) != 1 {
					t.Fatalf("after description update %d, recorded %d events, want 1", attempt, len(recorder.events))
				}
			}
			event := recorder.events[0]
			if event.Action != "update" || event.ResourceType != "workspace" ||
				event.OrganizationID == nil || *event.OrganizationID != f.org.ID ||
				event.ProjectID == nil || *event.ProjectID != f.project.ID ||
				event.Details["workspace_id"] != f.workspaceID || event.Details["description"] != tc.description {
				t.Errorf("workspace update event = %+v", event)
			}
		})
	}
}

func TestWorkspaceUpdateRecordsSettings(t *testing.T) {
	for _, route := range []string{"ByID", "ByName"} {
		t.Run(route, func(t *testing.T) {
			f := setupWorkspaceByIDAuthzFixture(t)
			path := "/workspaces/" + f.workspaceID
			if route == "ByName" {
				f.router.PATCH("/organizations/:name/workspaces/:workspace_name", f.h.Update)
				path = "/organizations/" + f.org.Name + "/workspaces/wsA"
			}

			binding := configureHostedBinding(t, "audit-binding")
			image := &models.RunImage{OrganizationID: f.org.ID, Name: "audit-image", Kind: models.RunImageKindTofu, Image: "example.com/audit:1"}
			if err := f.db.Create(image).Error; err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.db.Delete(image).Error; err != nil {
					t.Error(err)
				}
			})

			capacity, err := state.NewPublicationCapacity(
				state.PublicationBudget{MemoryBytes: 32 << 30, ScratchBytes: 2 << 30, Operations: 1},
				[]runnercontract.PublicationProfile{{Name: runnercontract.PublicationLarge, Qualification: "large-fixture"}},
				func(runnercontract.PublicationProfile) bool { return true },
			)
			if err != nil {
				t.Fatal(err)
			}
			f.h.stateRecoveryService = &state.Service{}
			f.h.stateRecoveryService.SetPublicationCapacity(capacity)

			for _, tc := range []struct {
				name, patch, key, value string
				retry                   bool
			}{
				{"IdentityBinding", fmt.Sprintf(`"attributes":{"identity-binding-id":%q}`, binding), "identity_binding_id", fmt.Sprintf("%q", binding), true},
				{"ClearIdentityBinding", `"attributes":{"identity-binding-id":null}`, "identity_binding_id", "null", true},
				{"RunImage", fmt.Sprintf(`"attributes":{"run-image-id":%q,"vcs-repo":null}`, image.ID), "run_image_id", fmt.Sprintf("%q", image.ID), true},
				{"PublicationProfile", `"attributes":{"state-publication-profile":"large"}`, "state_publication_profile", `"large"`, true},
				{"TagBindings", `"relationships":{"tag-bindings":{"data":[{"type":"tag-bindings","attributes":{"key":"team","value":"private-audit-canary"}}]}}`, "tag_binding_keys", `["team"]`, false},
				{"ClearTagBindings", `"relationships":{"tag-bindings":{"data":[]}}`, "tag_binding_keys", `[]`, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					recorder := &workspaceUpdateRecorder{}
					f.h.recorder = recorder
					patch := func() {
						t.Helper()
						body := `{"data":{"type":"workspaces",` + tc.patch + `}}`
						response := wsAuthzRecord(t, f, http.MethodPatch, path, body, f.owner.ID)
						if response.Code != http.StatusOK {
							t.Fatalf("PATCH %s = %d %s", path, response.Code, response.Body.String())
						}
					}
					patch()
					if len(recorder.events) != 1 {
						t.Fatalf("recorded %d events, want 1", len(recorder.events))
					}
					event := recorder.events[0]
					change, present := event.Details[tc.key]
					got, err := json.Marshal(change)
					if err != nil {
						t.Fatal(err)
					}
					details, err := json.Marshal(event.Details)
					if err != nil {
						t.Fatal(err)
					}
					if event.Action != "update" || event.Details["workspace_id"] != f.workspaceID ||
						!present || string(got) != tc.value || strings.Contains(string(details), "private-audit-canary") {
						t.Errorf("workspace update details = %s, want %s = %s", details, tc.key, tc.value)
					}
					if tc.retry {
						patch()
						if len(recorder.events) != 1 {
							t.Errorf("recorded %d events after a retry, want 1", len(recorder.events))
						}
					}
				})
			}
		})
	}
}

type wsAuthzFixture struct {
	db          *gorm.DB
	router      *gin.Engine
	h           *WorkspaceHandlerV2
	org         *models.Organization
	project     *models.Project
	workspaceID string
	owner       *models.User // org A owners team
	outsider    *models.User // org B only
}

func setupWorkspaceByIDAuthzFixture(t *testing.T) *wsAuthzFixture {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	db, err := dbtest.Open(t, dbURL, &gorm.Config{})
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sfx := uuid.NewString()[:8]

	orgA := &models.Organization{ID: uuid.New(), Name: "wsauthz-a-" + sfx}
	orgB := &models.Organization{ID: uuid.New(), Name: "wsauthz-b-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "ws-own-" + sfx, Email: "ws-own-" + sfx + "@test.local"}
	outsider := &models.User{ID: uuid.New(), ZitadelSubject: "ws-out-" + sfx, Email: "ws-out-" + sfx + "@test.local"}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: orgA.ID, Name: "owners"}
	projA := &models.Project{ID: uuid.New(), OrganizationID: orgA.ID, Name: "projA-" + sfx}
	wsA := &models.Workspace{ID: "ws-" + sfx + "0000000", ProjectID: projA.ID, Name: "wsA"}

	adminAccess := "admin" // grants workspace write on the project's workspaces
	seed := []interface{}{
		orgA, orgB, owner, outsider, ownersTeam, projA, wsA,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgA.ID, UserID: owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: orgB.ID, UserID: outsider.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: ownersTeam.ID, ProjectID: projA.ID, Access: &adminAccess},
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	t.Cleanup(func() {
		// Delete children before parents to satisfy FK constraints (team_project_access
		// references both team and project; projects reference organizations).
		db.Unscoped().Where("id = ?", wsA.ID).Delete(&models.Workspace{})
		db.Where("team_id = ?", ownersTeam.ID).Delete(&models.TeamProjectAccess{})
		db.Where("team_id = ?", ownersTeam.ID).Delete(&models.TeamMember{})
		db.Where("id = ?", ownersTeam.ID).Delete(&models.Team{})
		db.Where("id = ?", projA.ID).Delete(&models.Project{})
		db.Where("organization_id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.OrganizationMember{})
		db.Where("id IN ?", []uuid.UUID{orgA.ID, orgB.ID}).Delete(&models.Organization{})
		db.Where("id IN ?", []uuid.UUID{owner.ID, outsider.ID}).Delete(&models.User{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	authService := auth.NewService(repository.NewUserRepository(db))
	rbacService := rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), repository.NewProjectRepository(db))
	h := NewWorkspaceHandlerV2(
		repository.NewWorkspaceRepository(db),
		repository.NewProjectRepository(db),
		orgRepo,
		repository.NewVCSConnectionRepository(db),
		repository.NewTeamRepository(db),
		nil,                             // poolRepo - unused on the gated paths
		repository.NewRunRepository(db), // runRepo - a workspace read names its current assessment result
		authService,
		nil, // activityService
		rbacService,
		nil, // vcsRegistry - maybeRegisterADOWebhook is nil-safe
		db,
	)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if v := c.GetHeader("X-Test-User"); v != "" {
			if id, err := uuid.Parse(v); err == nil {
				c.Set("user_id", id)
			}
		}
		c.Next()
	})
	router.DELETE("/workspaces/:id", h.DeleteByID)
	router.POST("/workspaces/:id/actions/safe-delete", h.SafeDeleteByID)
	router.PATCH("/workspaces/:id", h.UpdateByID)

	router.DELETE("/organizations/:name/workspaces/:workspace_name", h.Delete)
	router.POST("/organizations/:name/workspaces/:workspace_name/actions/safe-delete", h.SafeDelete)

	return &wsAuthzFixture{db: db, router: router, h: h, org: orgA, project: projA, workspaceID: wsA.ID, owner: owner, outsider: outsider}
}

func wsAuthzReq(t *testing.T, f *wsAuthzFixture, method, path, body string, asUser uuid.UUID) int {
	t.Helper()
	return wsAuthzRecord(t, f, method, path, body, asUser).Code
}

// wsAuthzRecord is wsAuthzReq with the whole answer.
func wsAuthzRecord(t *testing.T, f *wsAuthzFixture, method, path, body string, asUser uuid.UUID) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Content-Type", "application/json")
	if asUser != uuid.Nil {
		req.Header.Set("X-Test-User", asUser.String())
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

// TestWorkspaceByIDAuthz_CrossTenantDenied is the core AUD-011 assertion: an org-B
// outsider must not reach any org-A by-ID mutation endpoint, and anonymous callers
// get 401.
func TestWorkspaceByIDAuthz_CrossTenantDenied(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	base := "/workspaces/" + f.workspaceID
	patchBody := `{"data":{"type":"workspaces","attributes":{"description":"pwn"}}}`

	cases := []struct{ m, p, b string }{
		{http.MethodDelete, base, ""},
		{http.MethodPost, base + "/actions/safe-delete", ""},
		{http.MethodPatch, base, patchBody},
	}

	for _, e := range cases {
		t.Run("outsider "+e.m+" "+e.p, func(t *testing.T) {
			if code := wsAuthzReq(t, f, e.m, e.p, e.b, f.outsider.ID); code != http.StatusNotFound {
				t.Fatalf("outsider %s %s = %d, want 404", e.m, e.p, code)
			}
		})
		t.Run("anon "+e.m+" "+e.p, func(t *testing.T) {
			if code := wsAuthzReq(t, f, e.m, e.p, e.b, uuid.Nil); code != http.StatusUnauthorized {
				t.Fatalf("anon %s %s = %d, want 401", e.m, e.p, code)
			}
		})
	}
}

// TestWorkspaceByIDAuthz_OwnerAllowed confirms a legitimate org member (owners team,
// admin project access) can still update their own workspace by ID - the gate must
// not break the happy path.
func TestWorkspaceByIDAuthz_OwnerAllowed(t *testing.T) {
	f := setupWorkspaceByIDAuthzFixture(t)
	patchBody := `{"data":{"type":"workspaces","attributes":{"description":"owner-edit"}}}`
	if code := wsAuthzReq(t, f, http.MethodPatch, "/workspaces/"+f.workspaceID, patchBody, f.owner.ID); code != http.StatusOK {
		t.Fatalf("owner PATCH workspace = %d, want 200", code)
	}
}
