// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/hashicorp/go-tfe"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestTeamPermissionsThroughGoTFE(t *testing.T) {
	f := setupTeamAccessRoutes(t)
	server := httptest.NewServer(f.harness.h.router)
	t.Cleanup(server.Close)
	client, err := tfe.NewClient(&tfe.Config{Address: server.URL, Token: f.token, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	teams := repository.NewTeamRepository(f.db)
	teamName := func(t *testing.T) string {
		t.Helper()
		name := "grant-" + uuid.NewString()[:8]
		t.Cleanup(func() {
			team, err := teams.GetByName(f.org.ID, name)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return
			}
			if err == nil {
				err = teams.Delete(team.ID)
			}
			if err != nil {
				t.Errorf("cleaning up team %s: %v", name, err)
			}
		})
		return name
	}
	newTeam := func(t *testing.T) *tfe.Team {
		t.Helper()
		team, err := client.Teams.Create(ctx, f.org.Name, tfe.TeamCreateOptions{Name: new(teamName(t))})
		if err != nil {
			t.Fatal(err)
		}
		return team
	}
	workspace := &tfe.Workspace{ID: f.workspace.ID}
	project := &tfe.Project{ID: f.project.ID.String()}

	t.Run("organization flags read back as sent", func(t *testing.T) {
		team, err := client.Teams.Create(ctx, f.org.Name, tfe.TeamCreateOptions{
			Name: new(teamName(t)),
			OrganizationAccess: &tfe.OrganizationAccessOptions{
				ManageProjects: new(true), ManageWorkspaces: new(true),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.Teams.Read(ctx, team.ID)
		if err != nil {
			t.Fatal(err)
		}
		a := got.OrganizationAccess
		if !a.ManageProjects || !a.ManageWorkspaces || a.ReadProjects || a.ReadWorkspaces {
			t.Errorf("organization access = %+v, want the two manage flags alone, as the provider sent them", a)
		}
		got, err = client.Teams.Update(ctx, team.ID, tfe.TeamUpdateOptions{
			OrganizationAccess: &tfe.OrganizationAccessOptions{ManageProjects: new(false), ManageWorkspaces: new(false)},
		})
		if err != nil {
			t.Fatal(err)
		}
		a = got.OrganizationAccess
		if a.ManageProjects || a.ManageWorkspaces || a.ReadProjects || a.ReadWorkspaces {
			t.Errorf("organization access = %+v after removing both manage flags", a)
		}
	})

	t.Run("clearing workspace manage ends implied read access", func(t *testing.T) {
		team, err := client.Teams.Create(ctx, f.org.Name, tfe.TeamCreateOptions{
			Name: new(teamName(t)),
			OrganizationAccess: &tfe.OrganizationAccessOptions{
				ManageWorkspaces: new(true), ReadWorkspaces: new(false),
			},
		})
		require.NoError(t, err)
		user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@test.local"}
		seedTFEReadRow(t, f.db, user)
		variable := &models.Variable{WorkspaceID: f.workspace.ID, Key: "example", Value: "initial"}
		version := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: 1, Serial: new(1), Lineage: "workspace-manage", ResourcesProcessed: new(true)}
		for _, row := range []any{
			&models.OrganizationMember{UserID: user.ID, OrganizationID: f.org.ID},
			&models.TeamMember{UserID: user.ID, TeamID: uuid.MustParse(team.ID)},
			variable,
			version,
		} {
			seedTFEReadRow(t, f.db, row)
		}
		key, token, err := f.keys.CreateUserToken(user.ID, "workspace-manager", nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, f.db.Delete(key).Error) })

		workspacePath := "/api/v2/workspaces/" + f.workspace.ID
		paths := []string{workspacePath + "/vars/" + variable.ID, workspacePath + "/current-state-version"}
		for _, path := range paths {
			response := f.harness.do(t, token, http.MethodGet, path, nil)
			require.Equal(t, http.StatusOK, response.Code, path)
		}
		_, err = client.Teams.Update(ctx, team.ID, tfe.TeamUpdateOptions{
			OrganizationAccess: &tfe.OrganizationAccessOptions{ManageWorkspaces: new(false)},
		})
		require.NoError(t, err)
		for _, path := range paths {
			response := f.harness.do(t, token, http.MethodGet, path, nil)
			if response.Code != http.StatusNotFound && response.Code != http.StatusForbidden {
				t.Errorf("GET %s after clearing Manage returned %d, want 403 or 404", path, response.Code)
			}
		}
	})

	t.Run("unpaired organization read is refused", func(t *testing.T) {
		_, err := client.Teams.Create(ctx, f.org.Name, tfe.TeamCreateOptions{
			Name: new(teamName(t)),
			OrganizationAccess: &tfe.OrganizationAccessOptions{
				ReadProjects: new(true),
			},
		})
		if err == nil || !strings.Contains(err.Error(), "read-projects requires read-workspaces") {
			t.Errorf("creating unpaired read grant: %v, want read-workspaces refusal", err)
		}
	})

	t.Run("existing unpaired organization grant", func(t *testing.T) {
		team := newTeam(t)
		res := f.db.Model(&models.TeamOrganizationAccess{}).Where("team_id = ?", team.ID).Update("manage_projects", true)
		if res.Error != nil || res.RowsAffected != 1 {
			t.Fatalf("seeding unpaired grant: %v, %d rows", res.Error, res.RowsAffected)
		}
		if _, err := client.Teams.Update(ctx, team.ID, tfe.TeamUpdateOptions{
			OrganizationAccess: &tfe.OrganizationAccessOptions{ManageProjects: new(true), ManageModules: new(true)},
		}); err != nil {
			t.Fatalf("editing modules on an existing unpaired grant: %v", err)
		}
		if _, err := client.Teams.Update(ctx, team.ID, tfe.TeamUpdateOptions{
			OrganizationAccess: &tfe.OrganizationAccessOptions{ReadWorkspaces: new(true)},
		}); err == nil || !strings.Contains(err.Error(), "manage-projects requires manage-workspaces") {
			t.Errorf("editing the paired flags: %v, want manage-workspaces refusal", err)
		}
	})

	for _, want := range []tfe.TeamAccess{
		{Access: "read", Runs: "read", Variables: "read", StateVersions: "read", SentinelMocks: "read"},
		{Access: "plan", Runs: "plan", Variables: "read", StateVersions: "read", SentinelMocks: "none"},
		{Access: "write", Runs: "apply", Variables: "write", StateVersions: "write", SentinelMocks: "none", WorkspaceLocking: true},
		{Access: "admin", Runs: "apply", Variables: "write", StateVersions: "write", SentinelMocks: "read", WorkspaceLocking: true, RunTasks: true},
	} {
		t.Run("fixed workspace "+string(want.Access), func(t *testing.T) {
			added, err := client.TeamAccess.Add(ctx, tfe.TeamAccessAddOptions{Team: newTeam(t), Workspace: workspace, Access: &want.Access})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.TeamAccess.Read(ctx, added.ID)
			if err != nil {
				t.Fatal(err)
			}
			want.ID, want.Team, want.Workspace = got.ID, got.Team, got.Workspace
			if diff := cmp.Diff(want, *got); diff != "" {
				t.Errorf("workspace grant diff (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("custom workspace create and update", func(t *testing.T) {
		added, err := client.TeamAccess.Add(ctx, tfe.TeamAccessAddOptions{
			Team: newTeam(t), Workspace: workspace, Access: tfe.Access(tfe.AccessCustom),
			Runs: tfe.RunsPermission(tfe.RunsPermissionPlan),
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.TeamAccess.Update(ctx, added.ID, tfe.TeamAccessUpdateOptions{WorkspaceLocking: new(true)})
		if err != nil {
			t.Fatal(err)
		}
		want := tfe.TeamAccess{
			ID: got.ID, Team: got.Team, Workspace: got.Workspace, Access: "custom", Runs: "plan",
			Variables: "none", StateVersions: "none", SentinelMocks: "none", WorkspaceLocking: true,
		}
		if diff := cmp.Diff(want, *got); diff != "" {
			t.Errorf("workspace grant diff (-want +got):\n%s", diff)
		}
	})

	t.Run("custom project create", func(t *testing.T) {
		got, err := client.TeamProjectAccess.Add(ctx, tfe.TeamProjectAccessAddOptions{
			Team: newTeam(t), Project: project, Access: tfe.TeamProjectAccessCustom,
			WorkspaceAccess: &tfe.TeamProjectAccessWorkspacePermissionsOptions{Runs: tfe.WorkspaceRunsPermission(tfe.WorkspaceRunsPermissionApply)},
		})
		if err != nil {
			t.Fatal(err)
		}
		wantProject := tfe.TeamProjectAccessProjectPermissions{
			ProjectSettingsPermission: "read", ProjectTeamsPermission: "none", ProjectVariableSetsPermission: "none",
		}
		wantWorkspace := tfe.TeamProjectAccessWorkspacePermissions{
			WorkspaceRunsPermission: "apply", WorkspaceSentinelMocksPermission: "none",
			WorkspaceStateVersionsPermission: "none", WorkspaceVariablesPermission: "none",
		}
		if diff := cmp.Diff(&wantProject, got.ProjectAccess); diff != "" {
			t.Errorf("project permission diff (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff(&wantWorkspace, got.WorkspaceAccess); diff != "" {
			t.Errorf("workspace permission diff (-want +got):\n%s", diff)
		}
	})

	t.Run("custom project transition with one group", func(t *testing.T) {
		fixed, err := client.TeamProjectAccess.Add(ctx, tfe.TeamProjectAccessAddOptions{Team: newTeam(t), Project: project, Access: tfe.TeamProjectAccessRead})
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.TeamProjectAccess.Update(ctx, fixed.ID, tfe.TeamProjectAccessUpdateOptions{
			Access: tfe.ProjectAccess(tfe.TeamProjectAccessCustom),
			ProjectAccess: &tfe.TeamProjectAccessProjectPermissionsOptions{
				Teams: tfe.ProjectTeamsPermission(tfe.ProjectTeamsPermissionRead),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.Access != "custom" || got.ProjectAccess == nil || got.ProjectAccess.ProjectTeamsPermission != "read" ||
			got.WorkspaceAccess == nil || got.WorkspaceAccess.WorkspaceRunsPermission != "read" {
			t.Errorf("grant = %q, %+v, %+v", got.Access, got.ProjectAccess, got.WorkspaceAccess)
		}
	})

	t.Run("workspace edit preserves absent runs", func(t *testing.T) {
		grant := models.TeamWorkspaceAccess{TeamID: uuid.MustParse(newTeam(t).ID), WorkspaceID: workspace.ID, Variables: new("read")}
		if err := f.db.Create(&grant).Error; err != nil {
			t.Fatal(err)
		}
		got, err := client.TeamAccess.Update(ctx, grant.ID.String(), tfe.TeamAccessUpdateOptions{Variables: tfe.VariablesPermission(tfe.VariablesPermissionNone)})
		if err != nil {
			t.Fatal(err)
		}
		if got.Runs != "" || got.Variables != "none" {
			t.Errorf("workspace grant = %+v, want omitted runs and variables=none", got)
		}
	})

	t.Run("project edit preserves absent runs", func(t *testing.T) {
		grant := models.TeamProjectAccess{TeamID: uuid.MustParse(newTeam(t).ID), ProjectID: f.project.ID, Access: new("custom"), WorkspaceVariables: new("read")}
		if err := f.db.Create(&grant).Error; err != nil {
			t.Fatal(err)
		}
		got, err := client.TeamProjectAccess.Update(ctx, grant.ID.String(), tfe.TeamProjectAccessUpdateOptions{
			Access:          tfe.ProjectAccess(tfe.TeamProjectAccessCustom),
			WorkspaceAccess: &tfe.TeamProjectAccessWorkspacePermissionsOptions{Variables: tfe.WorkspaceVariablesPermission(tfe.WorkspaceVariablesPermissionNone)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.WorkspaceAccess == nil || got.WorkspaceAccess.WorkspaceRunsPermission != "" || got.WorkspaceAccess.WorkspaceVariablesPermission != "none" {
			t.Errorf("project workspace grant = %+v, want omitted runs and variables=none", got.WorkspaceAccess)
		}
	})

	t.Run("refused writes", func(t *testing.T) {
		team := newTeam(t)
		ws, err := client.TeamAccess.Add(ctx, tfe.TeamAccessAddOptions{Team: team, Workspace: workspace, Access: tfe.Access(tfe.AccessRead)})
		if err != nil {
			t.Fatal(err)
		}
		pr, err := client.TeamProjectAccess.Add(ctx, tfe.TeamProjectAccessAddOptions{Team: team, Project: project, Access: tfe.TeamProjectAccessRead})
		if err != nil {
			t.Fatal(err)
		}

		emptyWorkspace := document("team-workspaces", map[string]any{"access": "", "variables": "none"})
		emptyProject := document("team-projects", map[string]any{"access": "", "workspace-access": map[string]any{"variables": "none"}})
		unassigned := newTeam(t)
		createWorkspace := related(related(emptyWorkspace, "team", "teams", unassigned.ID), "workspace", "workspaces", workspace.ID)
		createProject := related(related(emptyProject, "team", "teams", unassigned.ID), "project", "projects", project.ID)
		workspacePath := "/api/v2/team-workspaces/" + ws.ID
		projectPath := "/api/v2/team-projects/" + pr.ID
		for _, tc := range []struct {
			name         string
			method, path string
			doc          any
			detail       string
		}{
			{"empty access on workspace create", "POST", "/api/v2/team-workspaces", createWorkspace, "access must be one of"},
			{"empty access on project create", "POST", "/api/v2/team-projects", createProject, "access must be one of"},
			{"empty access on workspace patch", "PATCH", workspacePath, document("team-workspaces", map[string]any{"access": ""}), "access must be one of"},
			{"empty access on project patch", "PATCH", projectPath, document("team-projects", map[string]any{"access": ""}), "access must be one of"},
			{"unknown access on workspace patch", "PATCH", workspacePath, document("team-workspaces", map[string]any{"access": "everything"}), "access must be one of"},
			{"custom permissions with fixed workspace access", "PATCH", workspacePath, document("team-workspaces", map[string]any{"access": "read", "runs": "apply"}), "custom permissions require"},
			{"custom permissions with fixed project access", "PATCH", projectPath, document("team-projects", map[string]any{"access": "read", "workspace-access": map[string]any{"runs": "apply"}}), "custom permissions require"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := f.harness.do(t, f.token, tc.method, tc.path, tc.doc)
				if res.Code != http.StatusUnprocessableEntity || !strings.Contains(res.Body.String(), tc.detail) {
					t.Errorf("got %d %s, want 422 mentioning %q", res.Code, res.Body, tc.detail)
				}
			})
		}
	})
}
