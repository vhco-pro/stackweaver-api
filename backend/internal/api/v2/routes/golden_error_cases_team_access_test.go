// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"net/http"
	"testing"
)

func init() {
	invalid := func(route string, prepare func(*testing.T, *writeRun) *http.Request) errorCase {
		return errorCase{route: route, name: "invalid-permission", summary: "A permission value is outside its allowed choices.", status: http.StatusUnprocessableEntity, prepare: prepare}
	}
	unpaired := func(route string, prepare func(*testing.T, *writeRun) *http.Request) errorCase {
		return errorCase{route: route, name: "missing-workspace-permission", summary: "Managing all projects requires managing all workspaces.", status: http.StatusUnprocessableEntity, prepare: prepare}
	}
	workspaceDoc := func() map[string]any {
		return document("team-workspaces", map[string]any{"access": "custom", "runs": "everything"})
	}
	projectDoc := func() map[string]any {
		return document("team-projects", map[string]any{"access": "custom", "workspace-access": map[string]any{"runs": "everything"}})
	}
	teamDoc := func() map[string]any {
		return document("teams", map[string]any{"name": "unpaired-managers", "organization-access": map[string]bool{"manage-projects": true}})
	}
	teamPatch := func() map[string]any {
		return document("teams", map[string]any{"organization-access": map[string]bool{"manage-projects": true}})
	}
	registerErrorCases(
		invalid("POST /api/v2/team-workspaces", func(t *testing.T, w *writeRun) *http.Request {
			doc := related(workspaceDoc(), "team", "teams", w.id("teams"))
			return w.jsonRequest(t, http.MethodPost, "/api/v2/team-workspaces", related(doc, "workspace", "workspaces", w.id("workspaces")))
		}),
		invalid("POST /api/v2/workspaces/:id/relationships/team-access", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/workspaces/:id/relationships/team-access"), related(workspaceDoc(), "team", "teams", w.id("teams")))
		}),
		invalid("PATCH /api/v2/team-workspaces/:id", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/team-workspaces/:id"), workspaceDoc())
		}),
		invalid("PATCH /api/v2/workspaces/:id/relationships/team-access/:access_id", func(t *testing.T, w *writeRun) *http.Request {
			workspace, access := workspaceSeededTeamAccess(t, w)
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/workspaces/"+workspace+"/relationships/team-access/"+access, workspaceDoc())
		}),
		invalid("POST /api/v2/team-projects", func(t *testing.T, w *writeRun) *http.Request {
			doc := related(projectDoc(), "team", "teams", w.id("teams"))
			return w.jsonRequest(t, http.MethodPost, "/api/v2/team-projects", related(doc, "project", "projects", w.id("projects")))
		}),
		invalid("POST /api/v2/projects/:id/relationships/team-access", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/projects/:id/relationships/team-access"), related(projectDoc(), "team", "teams", w.id("teams")))
		}),
		invalid("PATCH /api/v2/team-projects/:id", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/team-projects/:id"), projectDoc())
		}),
		invalid("PATCH /api/v2/projects/:id/relationships/team-access/:access_id", func(t *testing.T, w *writeRun) *http.Request {
			project, access := platformSeededProjectAccess(t, w)
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/projects/"+project+"/relationships/team-access/"+access, projectDoc())
		}),
		unpaired("POST /api/v2/organizations/:name/teams", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPost, w.path("/api/v2/organizations/:name/teams"), teamDoc())
		}),
		unpaired("PATCH /api/v2/organizations/:name/teams/:teamName", func(t *testing.T, w *writeRun) *http.Request {
			platformCreateTeam(t, w)
			return w.jsonRequest(t, http.MethodPatch, w.path("/api/v2/organizations/:name/teams")+"/golden-write-contractors", teamPatch())
		}),
		unpaired("PATCH /api/v2/teams/:id", func(t *testing.T, w *writeRun) *http.Request {
			return w.jsonRequest(t, http.MethodPatch, "/api/v2/teams/"+platformCreateTeam(t, w), teamPatch())
		}),
	)
}
