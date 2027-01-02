// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A notification configuration created with `enabled: false` must be stored disabled, one created
// with true must be enabled, and one created without the attribute must be disabled: the Terraform
// Enterprise API documents the create attribute's default as false, go-tfe refuses to send a
// create without it, and the tfe provider's own default is false. The three create routes
// (workspace, project, team) share one code path and are all covered.
//
// The defect this test was written against: NotificationConfiguration.Enabled carried
// `gorm:"default:true"`, and GORM substitutes a literal default for a zero value in the INSERT
// (and writes it back into the struct), so a false sent on create was stored and answered as
// true, and the configuration delivered.
//
// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Cleanup is strictly
// row-scoped (the database may be live). Run with:
//
//	go test -tags integration ./internal/api/v2/handlers/terraform/ -run TestNotificationConfigurationCreate_Enabled

//go:build integration

package terraform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	tfe "github.com/hashicorp/go-tfe"
	tfejsonapi "github.com/hashicorp/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/notification"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type notificationConfigFixture struct {
	db        *gorm.DB
	orgID     uuid.UUID
	router    *gin.Engine
	configIDs *[]string
	routes    []notificationConfigRoute
	redis     *redis.Client
}

type notificationConfigRoute struct {
	scope, path string
}

func newNotificationConfigFixture(t *testing.T) notificationConfigFixture {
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

	org := &models.Organization{ID: uuid.New(), Name: "ncenabled-" + sfx}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "ncenabled-" + sfx, Email: "ncenabled-" + sfx + "@test.local"}
	ownersTeam := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "ncenabled-proj-" + sfx}
	workspace := &models.Workspace{ID: "ws-nc" + uuid.NewString()[:14], ProjectID: project.ID, Name: "ncenabled-ws-" + sfx}
	// Workspace permissions resolve through project access, which the owners team does not get
	// by name alone; admin on the project grants workspace write.
	adminAccess := "admin"
	seed := []any{
		org, owner, ownersTeam, project, workspace,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: ownersTeam.ID, UserID: owner.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: ownersTeam.ID, ProjectID: project.ID, Access: &adminAccess},
	}
	for _, obj := range seed {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	var configIDs []string
	t.Cleanup(func() {
		// Row-scoped only: exactly the configurations the cases below created, by id.
		if len(configIDs) > 0 {
			db.Where("id IN ?", configIDs).Delete(&models.NotificationConfiguration{})
		}
		db.Where("id = ?", workspace.ID).Delete(&models.Workspace{})
		db.Where("team_id = ?", ownersTeam.ID).Delete(&models.TeamProjectAccess{})
		db.Where("team_id = ?", ownersTeam.ID).Delete(&models.TeamMember{})
		db.Where("id = ?", ownersTeam.ID).Delete(&models.Team{})
		db.Where("id = ?", project.ID).Delete(&models.Project{})
		db.Where("organization_id = ?", org.ID).Delete(&models.OrganizationMember{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id = ?", owner.ID).Delete(&models.User{})
	})

	orgRepo := repository.NewOrganizationRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	key, err := crypto.NewCryptoService(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	configRepo := repository.NewNotificationConfigurationRepository(db)
	notifier := notification.NewService(configRepo, key, "")
	budget := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: budget.Addr(), ContextTimeoutEnabled: true})
	t.Cleanup(func() { _ = client.Close() })
	notifier.SetRunEmailRedis(client)
	h := NewNotificationConfigurationHandlerV2(
		configRepo,
		repository.NewWorkspaceRepository(db),
		projectRepo,
		orgRepo,
		teamRepo,
		auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, teamRepo, projectRepo),
		key,
		notifier,
	)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", owner.ID)
		if c.GetHeader("X-Test-Key-Level") == "read" {
			c.Set("token_kind", models.APIKeyKindOrg)
			c.Set("token_org_id", org.ID)
			c.Set("api_key", &models.APIKey{Kind: models.APIKeyKindOrg, OrganizationID: &org.ID, Scopes: models.StringArray{"org:" + org.ID.String() + ":read"}})
			c.Request = c.Request.WithContext(rbac.WithRequestKey(c.Request.Context(), rbac.RequestKey{Level: "read"}))
		}
		c.Next()
	})
	router.POST("/api/v2/workspaces/:id/notification-configurations", h.Create)
	router.POST("/api/v2/projects/:id/notification-configurations", h.CreateForProject)
	router.POST("/api/v2/teams/:id/notification-configurations", h.CreateForTeam)
	router.GET("/api/v2/notification-configurations/:id", h.Read)
	router.PATCH("/api/v2/notification-configurations/:id", h.Update)
	router.GET("/api/v2/workspaces/:id/notification-configurations", h.List)
	router.GET("/api/v2/projects/:id/notification-configurations", h.ListForProject)
	router.GET("/api/v2/teams/:id/notification-configurations", h.ListForTeam)
	router.POST("/api/v2/notification-configurations/:id/actions/verify", h.Verify)

	return notificationConfigFixture{
		db: db, orgID: org.ID, router: router, configIDs: &configIDs, redis: client,
		routes: []notificationConfigRoute{
			{"workspace", "/api/v2/workspaces/" + workspace.ID + "/notification-configurations"},
			{"project", "/api/v2/projects/" + project.ID.String() + "/notification-configurations"},
			{"team", "/api/v2/teams/" + ownersTeam.ID.String() + "/notification-configurations"},
		},
	}
}

func TestNotificationConfigurationCreate_EnabledIsStoredAsSent(t *testing.T) {
	f := newNotificationConfigFixture(t)
	const destination = "https://fixture:password@example.com/private-hook?token=fixture#fragment"

	sent := func(v bool) *bool { return &v }
	cases := []struct {
		name    string
		enabled *bool // nil leaves the attribute out
		want    bool
	}{
		{"explicit false", sent(false), false},
		{"explicit true", sent(true), true},
		{"absent", nil, false},
	}
	for _, route := range f.routes {
		for _, tc := range cases {
			t.Run(route.scope+"/"+tc.name, func(t *testing.T) {
				attrs := map[string]any{
					"name":             "ncenabled-" + uuid.NewString()[:8],
					"destination-type": "generic",
					"url":              destination,
					"token":            "fixture-signing-token",
					"triggers":         []string{"run:completed"},
				}
				if tc.enabled != nil {
					attrs["enabled"] = *tc.enabled
				}
				code, id, created := createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", attrs)
				if code != http.StatusCreated {
					t.Fatalf("create = %d, want 201", code)
				}
				*f.configIDs = append(*f.configIDs, id)
				if got, ok := created["enabled"].(bool); !ok || got != tc.want {
					t.Errorf("create response: enabled = %v, want %t", created["enabled"], tc.want)
				}

				code, _, read := createEnabledRequest(t, f.router, http.MethodGet,
					"/api/v2/notification-configurations/"+id, "notification-configurations", nil)
				if code != http.StatusOK {
					t.Fatalf("read = %d, want 200", code)
				}
				if got, ok := read["enabled"].(bool); !ok || got != tc.want {
					t.Errorf("read back: enabled = %v, want %t", read["enabled"], tc.want)
				}
				if created["url"] != destination || read["url"] != destination {
					t.Error("a writer did not receive the destination")
				}
				var stored models.NotificationConfiguration
				if err := f.db.Take(&stored, "id = ?", id).Error; err != nil {
					t.Fatal(err)
				}
				if strings.Contains(stored.URL, "private-hook") {
					t.Error("the database holds the destination in plaintext")
				}
				resource := "/api/v2/notification-configurations/" + id
				for _, path := range []string{resource, route.path} {
					req := httptest.NewRequest(http.MethodGet, path, nil)
					req.Header.Set("X-Test-Key-Level", "read")
					response := httptest.NewRecorder()
					f.router.ServeHTTP(response, req)
					if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "private-hook") ||
						!strings.Contains(response.Body.String(), "https://example.com/***") {
						t.Errorf("read-only response to %s has status %d and did not mask the destination", path, response.Code)
					}
				}
				for _, patch := range []struct {
					name   string
					attrs  map[string]any
					url    string
					stored string
					token  string
				}{
					{"omitted URL and token", map[string]any{"name": "renamed"}, destination, stored.URL, stored.Token},
					{"null token", map[string]any{"token": nil}, destination, stored.URL, stored.Token},
					{"empty token", map[string]any{"token": ""}, destination, stored.URL, ""},
				} {
					code, _, patched := createEnabledRequest(t, f.router, http.MethodPatch, resource, "notification-configurations", patch.attrs)
					if code != http.StatusOK || patched["url"] != patch.url {
						t.Errorf("updating with %s did not return the expected destination (status %d)", patch.name, code)
					}
					var updated models.NotificationConfiguration
					if err := f.db.Take(&updated, "id = ?", id).Error; err != nil {
						t.Fatal(err)
					}
					if updated.URL != patch.stored {
						t.Errorf("updating with %s did not store the expected destination", patch.name)
					}
					if updated.Token != patch.token {
						t.Errorf("updating with %s did not store the expected signing token", patch.name)
					}
				}
			})
		}
	}
}

func TestNotificationConfigurationNameLength(t *testing.T) {
	f := newNotificationConfigFixture(t)
	const detail = "name must be at most 255 characters"
	for _, route := range f.routes {
		t.Run(route.scope, func(t *testing.T) {
			name := strings.Repeat("é", 255)
			oversizedCreate := fmt.Sprintf(`"name":%q,"destination-type":"email","email-addresses":["ops@example.com"],"triggers":["run:completed"]`, strings.Repeat("a", 256))
			code, id, created := createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", map[string]any{
				"name": name, "destination-type": "email", "email-addresses": []string{"ops@example.com"}, "triggers": []string{"run:completed"},
			})
			require.Equal(t, http.StatusCreated, code)
			*f.configIDs = append(*f.configIDs, id)
			require.Equal(t, name, created["name"])
			path := "/api/v2/notification-configurations/" + id

			for _, request := range []struct{ method, path, attributes string }{
				{http.MethodPost, route.path, oversizedCreate},
				{http.MethodPatch, path, fmt.Sprintf(`"name":%q`, name+"é")},
			} {
				t.Run(request.method, func(t *testing.T) {
					body := `{"data":{"type":"notification-configurations","attributes":{` + request.attributes + `}}}`
					req := httptest.NewRequest(request.method, request.path, strings.NewReader(body))
					req.Header.Set("Content-Type", "application/vnd.api+json")
					rec := httptest.NewRecorder()
					f.router.ServeHTTP(rec, req)
					require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
					require.Contains(t, rec.Body.String(), "/data/attributes/name")
					require.Contains(t, rec.Body.String(), detail)
				})
			}
			code, _, read := createEnabledRequest(t, f.router, http.MethodGet, path, "notification-configurations", nil)
			require.Equal(t, http.StatusOK, code)
			require.Equal(t, name, read["name"])
		})
	}
}

func TestRunEmailRecipientCap(t *testing.T) {
	f := newNotificationConfigFixture(t)

	for _, route := range f.routes[:2] {
		t.Run(route.scope+"/email-recipient-cap", func(t *testing.T) {
			var oversized []string
			for i := range 11 {
				oversized = append(oversized, fmt.Sprintf("operator-%d@example.com", i))
			}
			attrs := map[string]any{
				"name": "mail-" + uuid.NewString()[:8], "destination-type": "email",
				"email-addresses": oversized,
			}
			code, id, _ := createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", attrs)
			if id != "" {
				*f.configIDs = append(*f.configIDs, id)
			}
			if code != http.StatusUnprocessableEntity {
				t.Errorf("oversized create = %d, want 422", code)
			}

			attrs["name"] = "mail-" + uuid.NewString()[:8]
			attrs["email-addresses"] = oversized[:10]
			code, id, _ = createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", attrs)
			if code != http.StatusCreated {
				t.Fatalf("create = %d, want 201", code)
			}
			*f.configIDs = append(*f.configIDs, id)
			path := "/api/v2/notification-configurations/" + id
			code, _, _ = createEnabledRequest(t, f.router, http.MethodPatch, path, "notification-configurations",
				map[string]any{"email-addresses": oversized})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("oversized update = %d, want 422", code)
			}
			code, _, edited := createEnabledRequest(t, f.router, http.MethodPatch, path, "notification-configurations",
				map[string]any{"email-addresses": []string{"replacement@example.com"}})
			emails, _ := edited["email-addresses"].([]any)
			if code != http.StatusOK || len(emails) != 1 || emails[0] != "replacement@example.com" {
				t.Errorf("valid update = %d, %v, want the replacement recipient", code, emails)
			}
		})
	}
}

func TestNotificationConfigurationRefusesAnUnusableURL(t *testing.T) {
	f := newNotificationConfigFixture(t)
	for _, route := range f.routes {
		t.Run(route.scope, func(t *testing.T) {
			attrs := map[string]any{"name": "url-" + uuid.NewString()[:8], "destination-type": "generic", "url": "https://example.com/hook"}
			code, id, _ := createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", attrs)
			if code != http.StatusCreated {
				t.Fatalf("create = %d, want 201", code)
			}
			*f.configIDs = append(*f.configIDs, id)
			for _, unusable := range []string{"https://example.com/%zz", "example.com/hook", "ftp://example.com/hook", "https:///hook"} {
				attrs["url"] = unusable
				code, refused, _ := createEnabledRequest(t, f.router, http.MethodPost, route.path, "notification-configurations", attrs)
				if refused != "" {
					*f.configIDs = append(*f.configIDs, refused)
				}
				if code != http.StatusUnprocessableEntity {
					t.Errorf("create with %q = %d, want 422", unusable, code)
				}
				if code, _, _ := createEnabledRequest(t, f.router, http.MethodPatch, "/api/v2/notification-configurations/"+id,
					"notification-configurations", map[string]any{"url": unusable}); code != http.StatusUnprocessableEntity {
					t.Errorf("update to %q = %d, want 422", unusable, code)
				}
			}
		})
	}
}

func TestEnabledRunEmailRequiresRecipients(t *testing.T) {
	f := newNotificationConfigFixture(t)
	const resource = "notification-configurations"
	for _, route := range f.routes[:2] {
		t.Run(route.scope, func(t *testing.T) {
			attrs := map[string]any{
				"name": "Errors", "destination-type": "email", "enabled": true,
				"triggers": []string{"run:errored"}, "email-addresses": []string{},
			}
			code, id, _ := createEnabledRequest(t, f.router, http.MethodPost, route.path, resource, attrs)
			if id != "" {
				*f.configIDs = append(*f.configIDs, id)
			}
			if code != http.StatusUnprocessableEntity {
				t.Errorf("create enabled without recipients = %d, want 422", code)
			}

			attrs["name"] = "Draft"
			attrs["enabled"] = false
			delete(attrs, "email-addresses")
			code, id, _ = createEnabledRequest(t, f.router, http.MethodPost, route.path, resource, attrs)
			if code != http.StatusCreated {
				t.Fatalf("create disabled without recipients = %d, want 201", code)
			}
			*f.configIDs = append(*f.configIDs, id)
			path := "/api/v2/notification-configurations/" + id
			code, _, _ = createEnabledRequest(t, f.router, http.MethodPatch, path, resource,
				map[string]any{"enabled": true})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("enable without recipients = %d, want 422", code)
			}
			code, _, _ = createEnabledRequest(t, f.router, http.MethodPatch, path, resource,
				map[string]any{"enabled": true, "email-addresses": []string{"operator@example.test"}})
			if code != http.StatusOK {
				t.Fatalf("enable with a recipient = %d, want 200", code)
			}
			code, _, _ = createEnabledRequest(t, f.router, http.MethodPatch, path, resource,
				map[string]any{"email-addresses": []string{}})
			if code != http.StatusUnprocessableEntity {
				t.Errorf("clear all recipients while enabled = %d, want 422", code)
			}
		})
	}
}

func TestEnabledWorkspaceEmailNamesAddressFieldWhenOnlyUsersAreSent(t *testing.T) {
	f := newNotificationConfigFixture(t)
	destination := tfe.NotificationDestinationTypeEmail
	enabled := true
	name := "Notify users"
	var body bytes.Buffer
	if err := tfejsonapi.MarshalPayloadWithoutIncluded(&body, &tfe.NotificationConfigurationCreateOptions{
		DestinationType: &destination,
		Enabled:         &enabled,
		Name:            &name,
		Triggers:        []tfe.NotificationTriggerType{"run:errored"},
		EmailUsers:      []*tfe.User{{ID: "user-fixture"}},
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, f.routes[0].path, &body)
	req.Header.Set("Content-Type", "application/vnd.api+json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)

	var response struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.ID != "" {
		*f.configIDs = append(*f.configIDs, response.Data.ID)
	}
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("create with only email users = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if len(response.Errors) != 1 || !strings.Contains(response.Errors[0].Detail, "email-addresses") {
		t.Errorf("error should name email-addresses: %s", rec.Body.String())
	}
}

// A configuration that could never deliver, or would not fire, is refused when it is saved.
func TestNotificationConfiguration_RefusesWhatCannotDeliver(t *testing.T) {
	f := newNotificationConfigFixture(t)
	path := f.routes[0].path
	valid := func(changes map[string]any) map[string]any {
		attrs := map[string]any{
			"name": "nc-" + uuid.NewString()[:8], "destination-type": "generic", "url": "https://example.com/hook",
			"enabled": true, "triggers": []string{"run:errored"},
		}
		maps.Copy(attrs, changes)
		return attrs
	}
	send := func(method, path string, attrs map[string]any) (int, string) {
		code, id, _ := createEnabledRequest(t, f.router, method, path, "notification-configurations", attrs)
		if code == http.StatusCreated {
			*f.configIDs = append(*f.configIDs, id)
		}
		return code, id
	}
	code, id := send(http.MethodPost, path, valid(map[string]any{
		"triggers": []string{"run:completed", "assessment:drifted", "workspace:auto_destroy_reminder"},
	}))
	require.Equal(t, http.StatusCreated, code)
	code, mail := send(http.MethodPost, path, valid(map[string]any{"destination-type": "email", "url": "", "enabled": false}))
	require.Equal(t, http.StatusCreated, code, "a disabled email configuration may wait for its recipients")

	for name, changes := range map[string]map[string]any{
		"blank name":          {"name": "  "},
		"unknown destination": {"destination-type": "pager"},
		"unknown trigger":     {"triggers": []string{"run:error"}},
		"no url":              {"url": ""},
		"no recipients":       {"destination-type": "email", "url": "", "email-addresses": []string{}},
	} {
		if code, _ := send(http.MethodPost, path, valid(changes)); code != http.StatusUnprocessableEntity {
			t.Errorf("creating with %s = %d, want 422", name, code)
		}
	}
	for name, edit := range map[string]struct {
		id    string
		attrs map[string]any
	}{
		"blank name":                 {id, map[string]any{"name": ""}},
		"unknown destination":        {id, map[string]any{"destination-type": "pager"}},
		"unknown trigger":            {id, map[string]any{"triggers": []string{"run:error"}}},
		"enabling without recipient": {mail, map[string]any{"enabled": true}},
		"cleared url":                {id, map[string]any{"url": ""}},
		"webhook without url":        {mail, map[string]any{"destination-type": "slack"}},
	} {
		var before, after models.NotificationConfiguration
		require.NoError(t, f.db.Take(&before, "id = ?", edit.id).Error)
		if code, _ := send(http.MethodPatch, "/api/v2/notification-configurations/"+edit.id, edit.attrs); code != http.StatusUnprocessableEntity {
			t.Errorf("updating with %s = %d, want 422", name, code)
		}
		require.NoError(t, f.db.Take(&after, "id = ?", edit.id).Error)
		require.Equal(t, before, after, "updating with %s", name)
	}
	for name, edit := range map[string]struct {
		id    string
		attrs map[string]any
	}{
		"another webhook type": {id, map[string]any{"destination-type": "slack"}},
		"webhook with url":     {mail, map[string]any{"destination-type": "generic", "url": "https://example.com/hook"}},
	} {
		if code, _ := send(http.MethodPatch, "/api/v2/notification-configurations/"+edit.id, edit.attrs); code != http.StatusOK {
			t.Errorf("updating with %s = %d, want 200", name, code)
		}
	}
}
