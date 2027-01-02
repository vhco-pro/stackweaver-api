// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type projectionFixture struct {
	db                  *gorm.DB
	router              *gin.Engine
	org                 *models.Organization
	open, closed        *models.Project
	openWS, closedWS    *models.Workspace
	owner, member       *models.User
	ownerTok, memberTok string
	orgTok              string
}

// newProjectionFixture builds an organization with a project and workspace a member can see and a
// pair the member cannot, in a database its fixture created, with the legacy table shaped by shape.
func newProjectionFixture(t *testing.T, shape *audittest.LegacyShape) (*projectionFixture, *audittest.Fixture, string) {
	t.Helper()
	return newProjectionFixtureWith(t, shape, nil, nil)
}

// newProjectionFixtureWith is newProjectionFixture with extra legacy rows, built from the fixture's
// organization, projects and users before the legacy table is seeded, and with extra records created
// beside the fixture's own (other organizations and their memberships).
func newProjectionFixtureWith(t *testing.T, shape *audittest.LegacyShape, records func(*projectionFixture) []any, extra func(*projectionFixture) []audittest.LegacyRow) (*projectionFixture, *audittest.Fixture, string) {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	af := audittest.New(t)
	name := af.Database(true)
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	if err := models.AutoMigrate(db); err != nil {
		t.Fatal(err)
	}
	f := &projectionFixture{db: db}
	sfx := uuid.NewString()[:8]
	f.org = &models.Organization{ID: uuid.New(), Name: "proj-" + sfx, Email: "proj-" + sfx + "@test.local"}
	f.open = &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "open-" + sfx}
	f.closed = &models.Project{ID: uuid.New(), OrganizationID: f.org.ID, Name: "closed-" + sfx}
	f.openWS = &models.Workspace{ID: "ws-open" + sfx, ProjectID: f.open.ID, Name: "w-open-" + sfx}
	f.closedWS = &models.Workspace{ID: "ws-shut" + sfx, ProjectID: f.closed.ID, Name: "w-shut-" + sfx}
	f.owner = &models.User{ID: uuid.New(), ZitadelSubject: "proj-owner-" + sfx, Email: "owner-" + sfx + "@test.local"}
	f.member = &models.User{ID: uuid.New(), ZitadelSubject: "proj-member-" + sfx, Email: "member-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "owners"}
	devs := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: "developers"}
	read := "read"
	for _, obj := range []any{
		f.org, f.open, f.closed, f.openWS, f.closedWS, f.owner, f.member, owners, devs,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: f.owner.ID},
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: f.member.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: f.owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: devs.ID, UserID: f.member.ID},
		&models.TeamProjectAccess{ID: uuid.New(), TeamID: devs.ID, ProjectID: f.open.ID, Access: &read},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	if records != nil {
		for _, obj := range records(f) {
			if err := db.Create(obj).Error; err != nil {
				t.Fatalf("seed %T: %v", obj, err)
			}
		}
	}
	if shape != nil {
		long := strings.Repeat("r", 150)
		upper := strings.ToUpper(uuid.NewString())
		empty := ""
		at := time.Now().Add(-time.Hour)
		rows := []audittest.LegacyRow{
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, Action: "platform_admin.grant", ResourceType: "user", CreatedAt: at},
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, Action: "cache.poisoning_refused", ResourceType: "agent_pool", CreatedAt: at},
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, ProjectID: &f.open.ID, Action: "update", ResourceType: "project", ResourceID: &long, CreatedAt: at},
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, ProjectID: &f.open.ID, Action: "update", ResourceType: "project", ResourceID: &upper, CreatedAt: at},
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, ProjectID: &f.open.ID, Action: "update", ResourceType: "project", ResourceID: &empty, CreatedAt: at},
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, ProjectID: &f.closed.ID, Action: "update", ResourceType: "project", CreatedAt: at},
		}
		if shape.ResourceIDVarchar36 {
			rows = append(rows[:2], rows[3:]...)
		}
		if extra != nil {
			rows = append(rows, extra(f)...)
		}
		if err := audittest.SeedLegacy(af, name, "public", *shape, rows...); err != nil {
			t.Fatal(err)
		}
	}
	if err := models.MigrateAuditIntegrity(context.Background(), db); err != nil {
		t.Fatal(err)
	}

	rec := svcaudit.New(db)
	ownerMeta := coreaudit.Meta{UserID: &f.owner.ID, ActorType: new("user"), ActorDisplay: &f.owner.Email}
	events := []coreaudit.Event{
		svcaudit.ResourceEvent("update", "workspace", f.openWS.ID, f.openWS.Name, map[string]any{"name": "x"}, svcaudit.Scope{OrganizationID: &f.org.ID, ProjectID: &f.open.ID, WorkspaceID: &f.openWS.ID}, ownerMeta),
		svcaudit.ResourceEvent("update", "workspace", f.closedWS.ID, f.closedWS.Name, map[string]any{"name": "y"}, svcaudit.Scope{OrganizationID: &f.org.ID, ProjectID: &f.closed.ID, WorkspaceID: &f.closedWS.ID}, ownerMeta),
		svcaudit.ResourceEvent("create", "project", f.open.ID.String(), f.open.Name, nil, svcaudit.Scope{OrganizationID: &f.org.ID, ProjectID: &f.open.ID}, ownerMeta),
		{Action: "team_sync.member_removed", ResourceType: "team", Category: coreaudit.CategoryResource, OrganizationID: &f.org.ID, Meta: ownerMeta},
		{Action: "team_sync.member_added", ResourceType: "team", Category: coreaudit.CategorySystem, OrganizationID: &f.org.ID, Meta: ownerMeta},
		{Action: "platform_admin.grant", ResourceType: "user", Category: coreaudit.CategorySystem, OrganizationID: &f.org.ID, Meta: ownerMeta},
		{Action: "session.created", ResourceType: "session", Category: coreaudit.CategoryAuth, OrganizationID: &f.org.ID, Meta: ownerMeta},
		{Action: "identity.deactivated", ResourceType: "user", Category: coreaudit.CategoryResource, OrganizationID: &f.org.ID, Meta: ownerMeta},
	}
	if err := rec.RecordAll(context.Background(), events); err != nil {
		t.Fatalf("record: %v", err)
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	if _, f.ownerTok, err = keys.CreateUserToken(f.owner.ID, "proj-owner", nil); err != nil {
		t.Fatal(err)
	}
	if _, f.memberTok, err = keys.CreateUserToken(f.member.ID, "proj-member", nil); err != nil {
		t.Fatal(err)
	}
	if _, f.orgTok, err = keys.CreateAPIKey(f.owner.ID, "proj-org", []string{"org:" + f.org.ID.String() + ":admin"}, nil); err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	gin.SetMode(gin.TestMode)
	f.router = buildHarnessRouter(t, db, authService, identityFromEnv())
	return f, af, name
}

type listedActivity struct {
	ID         string
	Action     string
	Type       string
	ResourceID string
	PreChain   bool
	Workspace  string
	ProjectID  string
	ActorType  string
	Actor      string
	Details    map[string]any
}

func (f *projectionFixture) list(t *testing.T, path, token string) (int, []listedActivity) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		return w.Code, nil
	}
	var doc struct {
		Data []struct {
			ID         string `json:"id"`
			Attributes struct {
				Action       string         `json:"action"`
				Type         string         `json:"resource_type"`
				ResourceID   string         `json:"resource_id"`
				PreChain     *bool          `json:"pre-chain"`
				ProjectID    string         `json:"project_id"`
				ActorType    string         `json:"actor_type"`
				ActorDisplay *string        `json:"actor_display"`
				ActorName    string         `json:"actor_name"`
				ActorEmail   string         `json:"actor_email"`
				ActorFormer  bool           `json:"actor_former_member"`
				Details      map[string]any `json:"details"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	out := make([]listedActivity, len(doc.Data))
	for i, d := range doc.Data {
		if d.Attributes.PreChain == nil {
			t.Fatalf("%s: an activity resource has no pre-chain attribute", path)
		}
		if d.Attributes.ActorDisplay != nil {
			t.Fatalf("%s: an activity resource exposes actor_display", path)
		}
		ws, _ := d.Attributes.Details["workspace_id"].(string)
		out[i] = listedActivity{
			ID: d.ID, Action: d.Attributes.Action, Type: d.Attributes.Type, ResourceID: d.Attributes.ResourceID,
			PreChain: *d.Attributes.PreChain, Workspace: ws, ProjectID: d.Attributes.ProjectID, ActorType: d.Attributes.ActorType,
			Details: d.Attributes.Details,
			Actor:   strings.Trim(d.Attributes.ActorName+" "+d.Attributes.ActorEmail+map[bool]string{true: " former"}[d.Attributes.ActorFormer], " "),
		}
	}
	return w.Code, out
}

func actions(rows []listedActivity) string {
	var s []string
	for _, r := range rows {
		s = append(s, r.Action+"/"+r.Type+"/"+map[bool]string{true: "legacy", false: "chain"}[r.PreChain])
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

// TestActivityVisibility proves who reads which event of an organization: the exact rows, and the total
// that goes with them, for each kind of caller. An event about no project or workspace is for owners and
// for the user who caused it, and a removal from a team or the organization also for those who manage
// membership. An API key's event is for owners and its creator, whatever project it names.
func TestActivityVisibility(t *testing.T) {
	sfx := uuid.NewString()[:8]
	member := func(f *projectionFixture, name string, access *models.TeamOrganizationAccess) (*models.User, []any) {
		user := &models.User{ID: uuid.New(), ZitadelSubject: name + "-" + sfx, Email: name + "-" + sfx + "@test.local"}
		rows := []any{user, &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID}}
		if access != nil {
			team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: name, Visibility: "organization"}
			access.ID, access.TeamID = uuid.New(), team.ID
			rows = append(rows, team, access, &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID})
		}
		return user, rows
	}
	var plain, reader, manager, secretManager *models.User
	var reading *models.Team
	shown := &models.Team{ID: uuid.New(), Name: "shown-" + sfx, Visibility: "organization"}
	secret := &models.Team{ID: uuid.New(), Name: "secret-" + sfx, Visibility: "secret"}
	f, _, _ := newProjectionFixtureWith(t, nil, func(f *projectionFixture) []any {
		shown.OrganizationID, secret.OrganizationID = f.org.ID, f.org.ID
		rows := []any{shown, secret}
		var more []any
		plain, more = member(f, "plain", nil)
		rows = append(rows, more...)
		reader, more = member(f, "reader", &models.TeamOrganizationAccess{ReadWorkspaces: true, ReadProjects: true})
		reading, _ = more[2].(*models.Team)
		rows = append(rows, more...)
		manager, more = member(f, "manager", &models.TeamOrganizationAccess{ManageMembership: true})
		rows = append(rows, more...)
		secretManager, more = member(f, "secret-manager", &models.TeamOrganizationAccess{ManageMembership: true, AccessSecretTeams: true})
		return append(rows, more...)
	}, nil)

	org := svcaudit.Scope{OrganizationID: &f.org.ID}
	by := func(user *models.User) coreaudit.Meta {
		return coreaudit.Meta{UserID: &user.ID, ActorType: new("user"), ActorDisplay: &user.Email}
	}
	byKey := func(user *models.User) coreaudit.Meta {
		meta := by(user)
		id := uuid.New()
		meta.ActorType, meta.TokenID, meta.TokenKind, meta.AuthMethod = new("token"), &id, new("org"), new("api_key")
		return meta
	}
	removal := func(action, resourceType string, id uuid.UUID) coreaudit.Event {
		resource := id.String()
		return coreaudit.Event{
			Action: action, ResourceType: resourceType, Category: coreaudit.CategoryResource, OrganizationID: &f.org.ID, ResourceID: &resource, ResourceRef: &resource,
			Details: map[string]any{"user_id": uuid.NewString(), "case": action + "/" + resourceType + "/" + resource}, Meta: coreaudit.Meta{ActorType: new("system")},
		}
	}
	named := func(name string, event coreaudit.Event) coreaudit.Event {
		event.Details["case"] = name
		return event
	}
	shownRow := removal("team_sync.membership_removed", "team", shown.ID)
	secretRow := removal("team_sync.membership_removed", "team", secret.ID)
	leftRow := removal("team_sync.org_membership_removed", "organization", f.org.ID)
	shownRow.Details["case"], secretRow.Details["case"], leftRow.Details["case"] = "left a visible team", "left a secret team", "left the organization"
	move := svcaudit.WorkspaceMoveEvent(f.openWS.ID, f.openWS.Name, f.org.ID, f.closed.ID, f.open.ID, nil, map[string]any{"project": f.closed.Name}, by(f.owner))
	openProject := svcaudit.Scope{OrganizationID: &f.org.ID, ProjectID: &f.open.ID}
	if err := svcaudit.New(f.db).RecordAll(t.Context(), []coreaudit.Event{
		shownRow, secretRow, leftRow, named("move", move),
		named("credential in the open project", svcaudit.ResourceEvent("update", "git_credential", uuid.NewString(), "restricted credential", map[string]any{"grant_action": "grant"}, openProject, by(f.owner))),
		named("credential in the open workspace", svcaudit.ResourceEvent("update", "git_credential", uuid.NewString(), "restricted credential", map[string]any{"grant_action": "grant"}, svcaudit.Scope{OrganizationID: &f.org.ID, WorkspaceID: &f.openWS.ID}, by(f.owner))),
		named("connection in the open project", svcaudit.ResourceEvent("update", "vcs_connection", uuid.NewString(), "restricted account", map[string]any{"grant_action": "revoke"}, openProject, by(f.owner))),
		named("before the move", svcaudit.ResourceEvent("update", "workspace", f.openWS.ID, f.openWS.Name, nil, svcaudit.Scope{OrganizationID: &f.org.ID, ProjectID: &f.closed.ID, WorkspaceID: &f.openWS.ID}, by(f.owner))),
		named("by a key the member made", svcaudit.ResourceEvent("update", "organization", f.org.ID.String(), f.org.Name, nil, org, byKey(f.member))),
		named("credential", svcaudit.ResourceEvent("create", "git_credential", uuid.NewString(), "restricted credential", nil, org, by(f.owner))),
		named("settings", svcaudit.ResourceEvent("update", "organization", f.org.ID.String(), f.org.Name, nil, org, by(f.owner))),
		named("owner's key", svcaudit.APIKeyEvent("create", uuid.New(), "owner key", org, by(f.owner))),
		named("owner's project key", svcaudit.APIKeyEvent("create", uuid.New(), "owner project key", openProject, by(f.owner))),
		named("member's key", svcaudit.APIKeyEvent("create", uuid.New(), "member key", org, by(f.member))),
		named("plain's key", svcaudit.APIKeyEvent("create", uuid.New(), "plain key", org, by(plain))),
	}); err != nil {
		t.Fatal(err)
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	userToken := func(user *models.User) string {
		_, token, err := keys.CreateUserToken(user.ID, "visibility", nil)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	scopedToken := func(user *models.User, scope string) string {
		_, token, err := keys.CreateAPIKey(user.ID, "visibility", []string{scope}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	fixtureRows := []string{"create/project/open", "update/workspace/open"}
	ownerOnly := []string{"by a key the member made", "connection in the open project", "credential", "credential in the open project", "credential in the open workspace", "left a secret team", "left a visible team", "left the organization", "member's key", "owner's key", "owner's project key", "plain's key", "settings", "team_sync.member_removed/team/"}
	everything := slices.Concat(fixtureRows, ownerOnly, []string{"before the move", "move with its source", "update/workspace/closed"})
	_, teamToken, err := keys.CreateTeamToken(f.owner.ID, reading.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, token string
		want        []string
	}{
		{"an owner", f.ownerTok, everything},
		{"an owner's organization key", f.orgTok, everything},
		{"an owner's key for one project", scopedToken(f.owner, "project:"+f.open.ID.String()+":admin"), slices.Concat(fixtureRows, []string{"move"})},
		{"a member without a grant", userToken(plain), []string{"plain's key"}},
		{"a member with one project", f.memberTok, slices.Concat(fixtureRows, []string{"member's key", "move"})},
		{"a reader of every project and workspace", userToken(reader), slices.Concat(fixtureRows, []string{"before the move", "move", "update/workspace/closed"})},
		{"the key of a team that reads every project and workspace", teamToken, slices.Concat(fixtureRows, []string{"before the move", "move", "update/workspace/closed"})},
		{"a membership manager", userToken(manager), []string{"left a visible team", "left the organization"}},
		{"a membership manager who sees secret teams", userToken(secretManager), []string{"left a secret team", "left a visible team", "left the organization"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := "/api/v2/activities?organization_id=" + f.org.ID.String()
			if total := f.total(t, path+"&page[size]=2", tt.token); total != len(tt.want) {
				t.Errorf("total = %d, want %d", total, len(tt.want))
			}
			label := func(rows []listedActivity) []string {
				out := make([]string, 0, len(rows))
				for _, r := range rows {
					name, _ := r.Details["case"].(string)
					switch {
					case name == "move" && r.Details["consequences"] != nil && r.Details["source-project-id"] != nil:
						name = "move with its source"
					case name == "move" && (r.Details["consequences"] != nil || r.Details["source-project-id"] != nil):
						name = "move with a part of its source"
					case name == "":
						place := map[string]string{f.open.ID.String(): "open", f.closed.ID.String(): "closed"}[r.ProjectID]
						name = r.Action + "/" + r.Type + "/" + place
					}
					out = append(out, name)
				}
				sort.Strings(out)
				return out
			}
			code, rows := f.list(t, path+"&page[size]=100", tt.token)
			want := slices.Sorted(slices.Values(tt.want))
			if got := label(rows); code != http.StatusOK || !slices.Equal(got, want) {
				t.Errorf("organization list = %d\n got %q\nwant %q", code, got, want)
			}
		})
	}

	t.Run("the workspace list keeps the source of a move from its reader", func(t *testing.T) {
		code, rows := f.list(t, "/api/v2/activities?action=move&workspace_id="+f.openWS.ID, f.memberTok)
		if code != http.StatusOK || len(rows) != 1 || rows[0].Details["consequences"] != nil || rows[0].Details["source-project-id"] != nil {
			t.Errorf("workspace list = %d, %+v; want the move without its source", code, rows)
		}
	})
	t.Run("recent activity of a project key names no organization event", func(t *testing.T) {
		code, rows := f.list(t, "/api/v2/activities/recent?limit=50", scopedToken(f.owner, "project:"+f.open.ID.String()+":admin"))
		got := make([]string, 0, len(rows))
		for _, r := range rows {
			got = append(got, r.Action+"/"+r.Type)
		}
		sort.Strings(got)
		if want := []string{"create/project", "move/workspace", "update/workspace"}; code != http.StatusOK || !slices.Equal(got, want) {
			t.Errorf("recent = %d %q, want %q", code, got, want)
		}
	})
	t.Run("a person's own log leaves out what a key they made did", func(t *testing.T) {
		for _, path := range []string{"/api/v2/activities?page[size]=100", "/api/v2/activities/recent?limit=50"} {
			code, rows := f.list(t, path, f.memberTok)
			if code != http.StatusOK || len(rows) == 0 {
				t.Errorf("%s = %d with %d rows, want the member's own", path, code, len(rows))
			}
			for _, r := range rows {
				if r.Details["case"] == "by a key the member made" {
					t.Errorf("%s lists an event of a key", path)
				}
			}
		}
	})
}

// TestActivityActors proves whom each kind of caller sees named beside an event they read: an owner
// everybody and the organization's and teams' keys, somebody who manages membership the people of the
// members page, and anybody else only themselves. Who left is a former member, and nobody is told that
// who may not see the members. A page names all of its people with one query.
func TestActivityActors(t *testing.T) {
	sfx := uuid.NewString()[:8]
	var reader, manager, unlisted, left *models.User
	var reading *models.Team
	gone := uuid.New()
	f, _, _ := newProjectionFixtureWith(t, nil, func(f *projectionFixture) []any {
		var rows []any
		person := func(name string, listed bool, access *models.TeamOrganizationAccess) (*models.User, *models.Team) {
			user := &models.User{ID: uuid.New(), ZitadelSubject: name + "-" + sfx, Name: "Name of " + name, Email: name + "-" + sfx + "@test.local"}
			rows = append(rows, user)
			if listed {
				rows = append(rows, &models.OrganizationMember{ID: uuid.New(), OrganizationID: f.org.ID, UserID: user.ID})
			}
			if access == nil {
				return user, nil
			}
			team := &models.Team{ID: uuid.New(), OrganizationID: f.org.ID, Name: name, Visibility: "organization"}
			access.ID, access.TeamID = uuid.New(), team.ID
			rows = append(rows, team, access, &models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: user.ID})
			return user, team
		}
		reader, reading = person("reader", true, &models.TeamOrganizationAccess{ReadWorkspaces: true, ReadProjects: true})
		manager, _ = person("manager", true, &models.TeamOrganizationAccess{ReadWorkspaces: true, ReadProjects: true, ManageMembership: true})
		unlisted, _ = person("unlisted", false, &models.TeamOrganizationAccess{})
		left, _ = person("left", false, nil)
		// Being in another organization does not make somebody a member of this one.
		other := &models.Organization{ID: uuid.New(), Name: "other-" + sfx}
		return append(rows, other, &models.OrganizationMember{ID: uuid.New(), OrganizationID: other.ID, UserID: left.ID})
	}, nil)

	const action = "actor_case"
	event := func(name string, meta coreaudit.Meta) coreaudit.Event {
		ev := svcaudit.ResourceEvent(action, "project", f.open.ID.String(), f.open.Name, nil, svcaudit.Scope{OrganizationID: &f.org.ID, ProjectID: &f.open.ID}, meta)
		ev.Details["case"] = name
		return ev
	}
	by := func(id uuid.UUID) coreaudit.Meta {
		return coreaudit.Meta{UserID: &id, ActorType: new("user"), ActorDisplay: new("recorded@test.local")}
	}
	byKey := func(id uuid.UUID, kind, name string) coreaudit.Meta {
		token := uuid.New()
		return coreaudit.Meta{UserID: &id, ActorType: new("token"), TokenID: &token, TokenKind: &kind, ActorDisplay: &name}
	}
	if err := svcaudit.New(f.db).RecordAll(t.Context(), []coreaudit.Event{
		event("owner", by(f.owner.ID)), event("reader", by(reader.ID)), event("manager", by(manager.ID)),
		event("only in a team", by(unlisted.ID)), event("left", by(left.ID)), event("deleted", by(gone)),
		event("reader's personal token", byKey(reader.ID, "user", "laptop")),
		event("organization key", byKey(reader.ID, "org", "deploy key")),
		event("team key", byKey(reader.ID, "team", "Team Token")),
		event("job token", byKey(reader.ID, "job", "job terraform run-1 attempt 1")),
		event("system", coreaudit.Meta{ActorType: new("system"), ActorDisplay: new("sweeper")}),
		event("operator", coreaudit.Meta{ActorType: new("operator"), ActorDisplay: new("root")}),
	}); err != nil {
		t.Fatal(err)
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	userToken := func(user *models.User) string {
		_, token, err := keys.CreateUserToken(user.ID, "actors", nil)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	_, projectToken, err := keys.CreateAPIKey(f.owner.ID, "actors", []string{"project:" + f.open.ID.String() + ":admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, teamToken, err := keys.CreateTeamToken(reader.ID, reading.ID, f.org.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	named := func(user *models.User) string { return strings.TrimSpace(user.Name + " " + user.Email) }
	members := map[string]string{
		"owner": named(f.owner), "reader": named(reader), "reader's personal token": named(reader), "manager": named(manager),
		"left": "former", "deleted": "former",
	}
	everybody := maps.Clone(members)
	everybody["only in a team"], everybody["organization key"], everybody["team key"] = named(unlisted), "deploy key", "Team Token"
	self := map[string]string{"reader": named(reader), "reader's personal token": named(reader)}
	for _, tt := range []struct {
		name, token string
		want        map[string]string
	}{
		{"an owner", f.ownerTok, everybody},
		{"an owner's organization key", f.orgTok, everybody},
		{"an owner's key for one project", projectToken, nil},
		{"a member who manages membership", userToken(manager), members},
		{"a reader", userToken(reader), self},
		{"the key of a team that reads", teamToken, nil},
		{"a member with one project", f.memberTok, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, rows := f.list(t, "/api/v2/activities?action="+action+"&page[size]=100&organization_id="+f.org.ID.String(), tt.token)
			if code != http.StatusOK || len(rows) != 12 {
				t.Fatalf("list = %d with %d events, want all 12", code, len(rows))
			}
			for _, row := range rows {
				name, _ := row.Details["case"].(string)
				if row.Actor != tt.want[name] {
					t.Errorf("%s: actor = %q, want %q", name, row.Actor, tt.want[name])
				}
			}
		})
	}

	t.Run("a filter that is no ID is refused, not ignored", func(t *testing.T) {
		for _, path := range []string{"/api/v2/activities?organization_id=" + f.org.Name, "/api/v2/activities/recent?organization_id=" + f.org.Name, "/api/v2/activities?user_id=owner"} {
			if code, _ := f.list(t, path, f.ownerTok); code != http.StatusBadRequest {
				t.Errorf("%s = %d, want 400", path, code)
			}
		}
	})
	t.Run("a page looks its people up once", func(t *testing.T) {
		var lookups int
		if err := f.db.Callback().Query().After("gorm:query").Register("test:actors", func(tx *gorm.DB) {
			if strings.Contains(tx.Statement.SQL.String(), "AS listed") {
				lookups++
			}
		}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.db.Callback().Query().Remove("test:actors") }()
		if code, _ := f.list(t, "/api/v2/activities?page[size]=100&organization_id="+f.org.ID.String(), f.ownerTok); code != http.StatusOK || lookups != 1 {
			t.Errorf("list = %d with %d lookups, want one", code, lookups)
		}
	})
}

// total reads the count a list reports beside its page.
func (f *projectionFixture) total(t *testing.T, path, token string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	var doc struct {
		Meta struct {
			Pagination struct {
				Total int `json:"total-count"`
			} `json:"pagination"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("%s: decode: %v", path, err)
	}
	return doc.Meta.Pagination.Total
}

// TestActivityProjection proves AC-10: the activity surfaces keep each path's authorization and list
// the legacy rows beside the new ones, marked pre-chain, while auth, system and identity.* events stay
// out of every list and count; a legacy table of another shape reads its missing columns as null.
func TestActivityProjection(t *testing.T) {
	f, _, _ := newProjectionFixture(t, &audittest.LegacyShape{})
	orgQ := "/api/v2/activities?organization_id=" + f.org.ID.String()
	wsQ := "/api/v2/activities?workspace_id=" + f.openWS.ID

	t.Run("an owner sees every resource row of the organization", func(t *testing.T) {
		code, rows := f.list(t, orgQ, f.ownerTok)
		if code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
		got := actions(rows)
		for _, excluded := range []string{"platform_admin", "cache.poisoning_refused", "session.created", "identity.", "team_sync.member_added"} {
			if strings.Contains(got, excluded) {
				t.Fatalf("an excluded event is listed (%s): %s", excluded, got)
			}
		}
		for _, want := range []string{"update/workspace/chain", "create/project/chain", "team_sync.member_removed/team/chain", "update/project/legacy"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %s in %s", want, got)
			}
		}
		var long, upper, empty bool
		for _, r := range rows {
			switch {
			case len(r.ResourceID) == 150:
				long = true
			case r.ResourceID == "00000000-0000-0000-0000-000000000000":
				empty = true
			case r.PreChain && len(r.ResourceID) == 36 && r.ResourceID == strings.ToLower(r.ResourceID):
				upper = true
			}
		}
		if !long || !upper || !empty {
			t.Fatalf("legacy identifiers: 150 chars %v, uppercase rendered lowercase %v, empty as the zero UUID %v", long, upper, empty)
		}
	})

	t.Run("a member sees only what the member may read", func(t *testing.T) {
		code, rows := f.list(t, orgQ, f.memberTok)
		if code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
		for _, r := range rows {
			if r.Workspace == f.closedWS.ID || r.ProjectID == f.closed.ID.String() {
				t.Fatalf("the member sees a restricted row: %+v", r)
			}
		}
		if code, rows := f.list(t, wsQ, f.memberTok); code != http.StatusOK || len(rows) != 1 {
			t.Fatalf("workspace filter for the member: %d, %d rows", code, len(rows))
		}
		if code, _ := f.list(t, "/api/v2/activities?workspace_id="+f.closedWS.ID, f.memberTok); code == http.StatusOK {
			t.Fatal("the member read a restricted workspace's activity")
		}
	})

	t.Run("the action filter, the personal feed and recent activity", func(t *testing.T) {
		_, rows := f.list(t, orgQ+"&action=update", f.ownerTok)
		for _, r := range rows {
			if r.Action != "update" {
				t.Fatalf("the action filter let %s through", r.Action)
			}
		}
		_, personal := f.list(t, "/api/v2/activities", f.memberTok)
		if len(personal) != 0 {
			t.Fatalf("the member's personal feed lists %d rows, want none", len(personal))
		}
		_, recent := f.list(t, "/api/v2/activities/recent", f.ownerTok)
		if strings.Contains(actions(recent), "session.created") || len(recent) == 0 {
			t.Fatalf("recent activity: %s", actions(recent))
		}
		for _, row := range recent {
			want := "user"
			if row.PreChain {
				want = ""
			}
			if row.ActorType != want {
				t.Errorf("recent activity %s actor type = %q, want %q", row.ID, row.ActorType, want)
			}
		}
	})

	t.Run("usage counts leave out excluded events and include legacy rows", func(t *testing.T) {
		repo := repository.NewAuditLogRepository(f.db)
		w := repository.AnalyticsWindow{Since: time.Now().Add(-48 * time.Hour), Until: time.Now().Add(time.Hour)}
		total, err := repo.ActivityTotalByOrganization(f.org.ID, w)
		if err != nil {
			t.Fatal(err)
		}
		_, rows := f.list(t, orgQ+"&page[size]=100", f.ownerTok)
		if int(total) != len(rows) {
			t.Fatalf("usage counts %d, the owner's organization list holds %d", total, len(rows))
		}
		byAction, err := repo.ActivityByColumnForOrganization(f.org.ID, w, "action", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range byAction {
			if strings.HasPrefix(b.Label, "platform_admin") || b.Label == "session.created" || strings.HasPrefix(b.Label, "identity.") {
				t.Fatalf("usage groups an excluded action: %s", b.Label)
			}
		}
		daily, err := repo.ActivityDailyByOrganization(f.org.ID, w)
		if err != nil {
			t.Fatal(err)
		}
		var sum int64
		for _, d := range daily {
			sum += d.Count
		}
		if sum != total {
			t.Fatalf("daily counts sum to %d, the total is %d", sum, total)
		}
	})

	// An organization token lists as it does today: as the owner who created it.
	t.Run("an organization token", func(t *testing.T) {
		code, rows := f.list(t, orgQ, f.orgTok)
		_, owner := f.list(t, orgQ, f.ownerTok)
		if code != http.StatusOK || fmt.Sprint(rows) != fmt.Sprint(owner) {
			t.Fatalf("organization token: %d %v, want 200 and the owner's list %v", code, rows, owner)
		}
		code, rows = f.list(t, orgQ+"&action=update", f.orgTok)
		_, owner = f.list(t, orgQ+"&action=update", f.ownerTok)
		if code != http.StatusOK || fmt.Sprint(rows) != fmt.Sprint(owner) {
			t.Fatalf("organization token, updates: %d %v, want the owner's list %v", code, rows, owner)
		}
	})

	for label, shape := range map[string]audittest.LegacyShape{
		"varchar resource_id": {ResourceIDVarchar36: true},
		"no user_agent":       {DropColumns: []string{"user_agent"}},
		"an extra index":      {ExtraIndex: true},
		"no organization_id":  {DropColumns: []string{"organization_id"}},
		"an enum action":      {ActionEnum: true},
	} {
		t.Run("a legacy table with "+label, func(t *testing.T) {
			g, af, name := newProjectionFixture(t, &shape)
			code, rows := g.list(t, "/api/v2/activities?organization_id="+g.org.ID.String(), g.ownerTok)
			if code != http.StatusOK {
				t.Fatalf("status %d", code)
			}
			chained := 0
			for _, r := range rows {
				if !r.PreChain {
					chained++
				}
			}
			if chained != 4 {
				t.Fatalf("%d new rows listed, want 4", chained)
			}
			if label == "no organization_id" {
				for _, r := range rows {
					if r.PreChain {
						t.Fatal("a legacy row without an organization is listed in the organization feed")
					}
				}
				if _, personal := g.list(t, "/api/v2/activities", g.ownerTok); !strings.Contains(actions(personal), "legacy") {
					t.Fatal("a legacy row without an organization is missing from its user's own feed")
				}
			}
			if label == "an enum action" {
				legacy := 0
				for _, r := range rows {
					if r.PreChain {
						legacy++
						if r.Action != "update" {
							t.Errorf("a legacy %s row is listed; only resource rows belong in the feed", r.Action)
						}
					}
				}
				if legacy == 0 {
					t.Fatal("no legacy row is listed from a table whose action is an enum")
				}
			}
			if label == "no user_agent" {
				var ua *string
				g.db.Raw(`SELECT user_agent FROM public.audit_logs LIMIT 1`).Scan(&ua)
				_ = ua // new rows keep the column; the projection still reads it for them
			}
			// Dropping a projected column between two calls is read on the next call.
			if label == "an extra index" {
				if err := af.Exec(name, audittest.Superuser, `ALTER TABLE public.audit_logs_legacy DROP COLUMN user_agent`); err != nil {
					t.Fatal(err)
				}
				if code, _ := g.list(t, "/api/v2/activities?organization_id="+g.org.ID.String(), g.ownerTok); code != http.StatusOK {
					t.Fatalf("after dropping a legacy column: status %d", code)
				}
			}
		})
	}

	t.Run("the narrower legacy visibility", testLegacyVisibility)
	t.Run("legacy rows without an action and legacy text", testLegacyActionAndText)

	t.Run("no legacy table", func(t *testing.T) {
		g, _, _ := newProjectionFixture(t, nil)
		_, rows := g.list(t, "/api/v2/activities?organization_id="+g.org.ID.String(), g.ownerTok)
		for _, r := range rows {
			if r.PreChain {
				t.Fatal("a pre-chain row without a legacy table")
			}
		}
		if len(rows) != 4 {
			t.Fatalf("%d rows, want the 4 new resource rows", len(rows))
		}
	})

	t.Run("a project-only member loses access to the project activity when it is deleted", func(t *testing.T) {
		repo := repository.NewAuditLogRepository(f.db)
		window := repository.AnalyticsWindow{Since: time.Now().Add(-48 * time.Hour), Until: time.Now().Add(time.Hour)}
		usage := func() map[string]int64 {
			t.Helper()
			counts, err := repo.ActivityByColumnForOrganization(f.org.ID, window, "action", 50)
			if err != nil {
				t.Fatal(err)
			}
			byAction := make(map[string]int64, len(counts))
			for _, count := range counts {
				byAction[count.Label] = count.Count
			}
			return byAction
		}
		before := usage()
		projectPath := "/api/v2/projects/" + f.open.ID.String()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, projectPath,
			bytes.NewBufferString(`{"data":{"type":"projects","attributes":{"description":"before deletion"}}}`))
		req.Header.Set("Authorization", "Bearer "+f.ownerTok)
		req.Header.Set("Content-Type", "application/vnd.api+json")
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("updating the project: %d %s", w.Code, w.Body.String())
		}
		var events []models.AuditLog
		if err := f.db.Find(&events, "project_id = ? AND resource_type = 'project' AND action IN ('create', 'update')", f.open.ID).Error; err != nil {
			t.Fatal(err)
		}
		ids := make(map[string]string, len(events))
		for _, event := range events {
			if _, ok := event.Details["workspace_id"]; ok {
				t.Errorf("project %s %s has details.workspace_id", event.Action, event.ID)
			}
			ids[event.Action] = event.ID.String()
		}
		if len(events) != 2 || len(ids) != 2 {
			t.Fatalf("stored project events: %v, want one create and one update", ids)
		}
		assertFeed := func(label string, code int, rows []listedActivity) {
			t.Helper()
			if code != http.StatusOK {
				t.Fatalf("%s: status %d", label, code)
			}
			for _, action := range []string{"create", "update"} {
				if !slices.ContainsFunc(rows, func(row listedActivity) bool { return row.ID == ids[action] }) {
					t.Errorf("%s lacks project %s %s", label, action, ids[action])
				}
			}
		}
		assertUsage := func(label string) {
			t.Helper()
			counts := usage()
			// The create is the only one in the fixture, and the PATCH adds one update.
			if counts["create"] != 1 || counts["update"] != before["update"]+1 {
				t.Errorf("usage %s: %d creates and %d updates, want 1 and %d",
					label, counts["create"], counts["update"], before["update"]+1)
			}
		}
		code, live := f.list(t, orgQ, f.memberTok)
		assertFeed("member's feed before deletion", code, live)
		assertUsage("before deletion")
		req = httptest.NewRequestWithContext(t.Context(), http.MethodDelete, projectPath, nil)
		req.Header.Set("Authorization", "Bearer "+f.ownerTok)
		w = httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("deleting the project: %d %s", w.Code, w.Body.String())
		}
		code, retired := f.list(t, orgQ, f.memberTok)
		if code != http.StatusOK {
			t.Fatalf("member's organization feed after deletion: %d", code)
		}
		for _, row := range retired {
			if row.ProjectID == f.open.ID.String() || row.ID == ids["create"] || row.ID == ids["update"] {
				t.Errorf("member's feed retained activity from the deleted project: %+v", row)
			}
		}
		code, owner := f.list(t, orgQ, f.ownerTok)
		assertFeed("owner's feed after deletion", code, owner)
		if !slices.ContainsFunc(owner, func(row listedActivity) bool {
			return row.ProjectID == f.open.ID.String() && row.Type == "project" && row.Action == "delete"
		}) {
			t.Error("the owner's feed lacked the project delete event")
		}
		code, personal := f.list(t, "/api/v2/activities", f.ownerTok)
		assertFeed("actor's personal feed after deletion", code, personal)
		assertUsage("after deletion")
	})
}

// legacyVisibility is the fixture of AC-10's narrower legacy visibility: beside the base fixture, a
// second organization the owner belongs to and a third, which disables user tokens, that the member
// belongs to, with legacy rows told apart by resource type.
type legacyVisibility struct {
	*projectionFixture
	org2, org3 *models.Organization
	projectTok string // a key scoped to the open project, created by the owner
}

const (
	legacyMatch     = "legacy-ws-match"     // the member's row in the open workspace, its organization stored
	legacyNoOrg     = "legacy-ws-no-org"    // the open workspace in details, no organization stored
	legacyOtherOrg  = "legacy-ws-other-org" // the open workspace in details, the second organization stored
	legacyNoDetails = "legacy-no-details"   // the organization stored, no details, project or workspace
	legacyOrg2      = "legacy-org2"         // the owner's row in the second organization
	legacyOrg3      = "legacy-org3"         // the member's row in the organization that disables user tokens
)

func newLegacyVisibility(t *testing.T, shape audittest.LegacyShape) *legacyVisibility {
	t.Helper()
	v := &legacyVisibility{}
	sfx := uuid.NewString()[:8]
	v.org2 = &models.Organization{ID: uuid.New(), Name: "proj2-" + sfx, Email: "proj2-" + sfx + "@test.local"}
	v.org3 = &models.Organization{ID: uuid.New(), Name: "proj3-" + sfx, Email: "proj3-" + sfx + "@test.local", UserTokensEnabled: new(false)}
	records := func(f *projectionFixture) []any {
		return []any{
			v.org2, v.org3,
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: v.org2.ID, UserID: f.owner.ID},
			&models.OrganizationMember{ID: uuid.New(), OrganizationID: v.org3.ID, UserID: f.member.ID},
		}
	}
	extra := func(f *projectionFixture) []audittest.LegacyRow {
		at := time.Now().Add(-30 * time.Minute)
		inWS := map[string]any{"workspace_id": f.openWS.ID}
		return []audittest.LegacyRow{
			{OrganizationID: &f.org.ID, UserID: &f.member.ID, ProjectID: &f.open.ID, Action: "update", ResourceType: legacyMatch, Details: inWS, CreatedAt: at},
			{UserID: &f.owner.ID, Action: "update", ResourceType: legacyNoOrg, Details: inWS, CreatedAt: at},
			{OrganizationID: &v.org2.ID, UserID: &f.owner.ID, Action: "update", ResourceType: legacyOtherOrg, Details: inWS, CreatedAt: at},
			{OrganizationID: &f.org.ID, UserID: &f.owner.ID, Action: "update", ResourceType: legacyNoDetails, CreatedAt: at},
			{OrganizationID: &v.org2.ID, UserID: &f.owner.ID, Action: "update", ResourceType: legacyOrg2, CreatedAt: at},
			{OrganizationID: &v.org3.ID, UserID: &f.member.ID, Action: "update", ResourceType: legacyOrg3, CreatedAt: at},
		}
	}
	f, _, _ := newProjectionFixtureWith(t, &shape, records, extra)
	v.projectionFixture = f
	keys := apikey.NewService(repository.NewAPIKeyRepository(f.db), repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewTeamRepository(f.db))
	var err error
	if _, v.projectTok, err = keys.CreateAPIKey(f.owner.ID, "proj-project", []string{"project:" + f.open.ID.String() + ":read"}, nil); err != nil {
		t.Fatal(err)
	}
	return v
}

// legacyTypes returns the resource types of the legacy rows listed, sorted.
func legacyTypes(rows []listedActivity) []string {
	var out []string
	for _, r := range rows {
		if r.PreChain {
			out = append(out, r.Type)
		}
	}
	sort.Strings(out)
	return out
}

func hasType(rows []listedActivity, typ string) bool {
	for _, r := range rows {
		if r.Type == typ {
			return true
		}
	}
	return false
}

// testLegacyVisibility proves D3's legacy rules: whole-organization read decides the organization and
// workspace lists, the stored organization must match, and each credential reads its own feed within
// its reach.
func testLegacyVisibility(t *testing.T) {
	v := newLegacyVisibility(t, audittest.LegacyShape{})
	orgQ := "/api/v2/activities?organization_id=" + v.org.ID.String()
	wsQ := "/api/v2/activities?workspace_id=" + v.openWS.ID
	bothQ := orgQ + "&workspace_id=" + v.openWS.ID

	t.Run("a restricted member's workspace and combined lists hold only new rows", func(t *testing.T) {
		for _, q := range []string{wsQ, bothQ} {
			code, rows := v.list(t, q, v.memberTok)
			if code != http.StatusOK {
				t.Fatalf("%s: status %d", q, code)
			}
			if got := legacyTypes(rows); len(got) != 0 || len(rows) != 1 {
				t.Errorf("%s: the member sees %d rows, legacy %v, want the one new row", q, len(rows), got)
			}
		}
	})

	// A workspace filter alone reads as the combined one does: the workspace's organization narrows the
	// query, so that its index serves it. No writer stores a workspace's event under another
	// organization; one put there shows that the organization is part of the query.
	t.Run("a workspace list is held to the workspace's organization", func(t *testing.T) {
		stray := svcaudit.ResourceEvent("update", "stray", v.openWS.ID, v.openWS.Name, nil, svcaudit.Scope{OrganizationID: &v.org2.ID, WorkspaceID: &v.openWS.ID}, coreaudit.Meta{UserID: &v.owner.ID})
		if err := svcaudit.New(v.db).RecordAll(t.Context(), []coreaudit.Event{stray}); err != nil {
			t.Fatal(err)
		}
		code, rows := v.list(t, wsQ, v.ownerTok)
		if code != http.StatusOK || hasType(rows, "stray") {
			t.Errorf("status %d; the workspace list holds a row of another organization: %v", code, rows)
		}
	})

	t.Run("the owner's workspace and combined lists hold the matching legacy row only", func(t *testing.T) {
		for _, q := range []string{wsQ, bothQ} {
			code, rows := v.list(t, q, v.ownerTok)
			if code != http.StatusOK {
				t.Fatalf("%s: status %d", q, code)
			}
			if got := legacyTypes(rows); fmt.Sprint(got) != fmt.Sprint([]string{legacyMatch}) || len(rows) != 2 {
				t.Errorf("%s: the owner sees %d rows, legacy %v, want the new row and %s", q, len(rows), got, legacyMatch)
			}
		}
	})

	t.Run("the organization list", func(t *testing.T) {
		_, rows := v.list(t, orgQ+"&page[size]=100", v.memberTok)
		if got := legacyTypes(rows); len(got) != 0 {
			t.Errorf("the restricted member's organization list holds legacy rows %v", got)
		}
		_, rows = v.list(t, orgQ+"&page[size]=100", v.ownerTok)
		for _, want := range []string{legacyMatch, legacyNoDetails} {
			if !hasType(rows, want) {
				t.Errorf("the owner's organization list lacks %s: %v", want, legacyTypes(rows))
			}
		}
		for _, absent := range []string{legacyNoOrg, legacyOtherOrg, legacyOrg2, legacyOrg3} {
			if hasType(rows, absent) {
				t.Errorf("the owner's organization list holds %s", absent)
			}
		}
		repo := repository.NewAuditLogRepository(v.db)
		w := repository.AnalyticsWindow{Since: time.Now().Add(-48 * time.Hour), Until: time.Now().Add(time.Hour)}
		total, err := repo.ActivityTotalByOrganization(v.org.ID, w)
		if err != nil {
			t.Fatal(err)
		}
		if int(total) != len(rows) {
			t.Errorf("usage counts %d, the owner's organization list holds %d", total, len(rows))
		}
	})

	t.Run("own feeds", func(t *testing.T) {
		// A user token: the member's own legacy row, not the one in the organization that disables user
		// tokens.
		for _, q := range []string{"/api/v2/activities", "/api/v2/activities/recent"} {
			_, rows := v.list(t, q, v.memberTok)
			if got := legacyTypes(rows); fmt.Sprint(got) != fmt.Sprint([]string{legacyMatch}) {
				t.Errorf("%s through the member's user token: legacy %v, want [%s]", q, got, legacyMatch)
			}
		}
		// The owner's user token reaches both of the owner's organizations and the row with none.
		_, rows := v.list(t, "/api/v2/activities?page[size]=100", v.ownerTok)
		for _, want := range []string{legacyNoOrg, legacyOtherOrg, legacyNoDetails, legacyOrg2} {
			if !hasType(rows, want) {
				t.Errorf("the owner's own feed lacks %s: %v", want, legacyTypes(rows))
			}
		}
		// An organization key with whole-organization read: its own organization's legacy rows only.
		for _, q := range []string{"/api/v2/activities?page[size]=100", "/api/v2/activities/recent?limit=50"} {
			_, rows := v.list(t, q, v.orgTok)
			if !hasType(rows, legacyNoDetails) {
				t.Errorf("%s through the organization key lacks %s: %v", q, legacyNoDetails, legacyTypes(rows))
			}
			for _, absent := range []string{legacyNoOrg, legacyOtherOrg, legacyOrg2} {
				if hasType(rows, absent) {
					t.Errorf("%s through the organization key holds %s", q, absent)
				}
			}
		}
		// A key scoped to one project has no whole-organization read: no legacy row.
		for _, q := range []string{"/api/v2/activities?page[size]=100", "/api/v2/activities/recent?limit=50"} {
			code, rows := v.list(t, q, v.projectTok)
			if code != http.StatusOK {
				t.Fatalf("%s through the project key: status %d", q, code)
			}
			if got := legacyTypes(rows); len(got) != 0 {
				t.Errorf("%s through the project key holds legacy rows %v", q, got)
			}
		}
	})

	for _, col := range []string{"details", "project_id", "workspace_id"} {
		t.Run("a legacy table without "+col, func(t *testing.T) {
			g := newLegacyVisibility(t, audittest.LegacyShape{DropColumns: []string{col}})
			gq := "/api/v2/activities?organization_id=" + g.org.ID.String() + "&page[size]=100"
			if _, rows := g.list(t, gq, g.memberTok); len(legacyTypes(rows)) != 0 {
				t.Errorf("the restricted member's organization list holds legacy rows %v", legacyTypes(rows))
			}
			if _, rows := g.list(t, gq, g.ownerTok); !hasType(rows, legacyNoDetails) || !hasType(rows, legacyMatch) {
				t.Errorf("the owner's organization list lacks the organization's legacy rows: %v", legacyTypes(rows))
			}
			if _, rows := g.list(t, "/api/v2/activities", g.memberTok); !hasType(rows, legacyMatch) {
				t.Errorf("the member's own feed lacks its legacy row: %v", legacyTypes(rows))
			}
		})
	}
}

// testLegacyActionAndText proves that a legacy row without an action is listed and counted nowhere,
// and that legacy text longer than D1's bounds is listed, filtered and grouped whole.
func testLegacyActionAndText(t *testing.T) {
	longA := strings.Repeat("a", 100) + "-one"
	longB := strings.Repeat("a", 100) + "-two"
	typeA := strings.Repeat("t", 50) + "-one"
	typeB := strings.Repeat("t", 50) + "-two"
	shape := audittest.LegacyShape{NullableAction: true, TextColumns: true}
	var f *projectionFixture
	extra := func(p *projectionFixture) []audittest.LegacyRow {
		at := time.Now().Add(-20 * time.Minute)
		return []audittest.LegacyRow{
			{OrganizationID: &p.org.ID, UserID: &p.owner.ID, NullAction: true, ResourceType: "agent_pool", Details: map[string]any{"reason": "launcher text that must stay hidden"}, CreatedAt: at},
			{OrganizationID: &p.org.ID, UserID: &p.owner.ID, Action: longA, ResourceType: typeA, CreatedAt: at},
			{OrganizationID: &p.org.ID, UserID: &p.owner.ID, Action: longB, ResourceType: typeB, CreatedAt: at},
		}
	}
	f, _, _ = newProjectionFixtureWith(t, &shape, nil, extra)
	orgQ := "/api/v2/activities?organization_id=" + f.org.ID.String() + "&page[size]=100"

	_, rows := f.list(t, orgQ, f.ownerTok)
	for _, q := range []string{"/api/v2/activities?page[size]=100", "/api/v2/activities/recent?limit=50"} {
		_, own := f.list(t, q, f.ownerTok)
		rows = append(rows, own...)
	}
	for _, r := range rows {
		if r.Action == "" {
			t.Fatalf("a legacy row without an action is listed: %+v", r)
		}
	}
	for _, want := range [][2]string{{longA, typeA}, {longB, typeB}} {
		code, got := f.list(t, orgQ+"&action="+want[0], f.ownerTok)
		if code != http.StatusOK || len(got) != 1 || got[0].Action != want[0] || got[0].Type != want[1] {
			t.Errorf("?action=%s...: %d %d rows, want the one row whole", want[0][:10], code, len(got))
		}
	}
	repo := repository.NewAuditLogRepository(f.db)
	w := repository.AnalyticsWindow{Since: time.Now().Add(-48 * time.Hour), Until: time.Now().Add(time.Hour)}
	total, err := repo.ActivityTotalByOrganization(f.org.ID, w)
	if err != nil {
		t.Fatal(err)
	}
	if _, listed := f.list(t, orgQ, f.ownerTok); int(total) != len(listed) {
		t.Errorf("usage counts %d, the owner's organization list holds %d", total, len(listed))
	}
	for column, labels := range map[string][]string{"action": {longA, longB}, "resource_type": {typeA, typeB}} {
		groups, err := repo.ActivityByColumnForOrganization(f.org.ID, w, column, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range labels {
			found := false
			for _, g := range groups {
				if g.Label == "" {
					t.Errorf("by %s: a group without a label", column)
				}
				if g.Label == l && g.Count == 1 {
					found = true
				}
			}
			if !found {
				t.Errorf("by %s: %s... is not a distinct label counted once", column, l[:10])
			}
		}
	}

	t.Run("a legacy table without action", func(t *testing.T) {
		g, _, _ := newProjectionFixture(t, &audittest.LegacyShape{DropColumns: []string{"action"}})
		gq := "/api/v2/activities?organization_id=" + g.org.ID.String() + "&page[size]=100"
		_, rows := g.list(t, gq, g.ownerTok)
		if got := legacyTypes(rows); len(got) != 0 {
			t.Errorf("legacy rows without an action are listed: %v", got)
		}
		total, err := repository.NewAuditLogRepository(g.db).ActivityTotalByOrganization(g.org.ID, w)
		if err != nil {
			t.Fatal(err)
		}
		if int(total) != len(rows) {
			t.Errorf("usage counts %d, the list holds %d", total, len(rows))
		}
	})
}
