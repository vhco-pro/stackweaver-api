// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// Team access reads follow the rule Terraform Enterprise documents identically for
// workspace team access and project team access:
//
//	"Any member of an organization can view team access relative to their own team
//	 memberships, including secret teams of which they are a member."
//	"Organization owners and workspace/project admins can modify team access or view
//	 the full set of secret team accesses."
//
// So listing is gated on organization membership, not on team-management permission,
// and a caller sees only the access rows they are entitled to: rows for organization-visible
// teams, plus rows for secret teams they belong to. Callers who see every secret team
// (teamViewer below) see every row.
//
// See docs/internal/plans/features/teams/TEAMS_IMPLEMENTATION_PLAN.md and issue #679.

// teamVisibilityOrganization is the one Team.Visibility value that exposes a team to
// the whole organization. Team.Visibility defaults to "secret" (TFE's default), so
// anything else - including an empty legacy value - is treated as secret.
const teamVisibilityOrganization = "organization"

// teamIsOrganizationVisible reports whether every member of the organization may see
// that this team exists. Fails closed: an unrecognised or empty visibility is secret.
func teamIsOrganizationVisible(team models.Team) bool {
	return strings.EqualFold(strings.TrimSpace(team.Visibility), teamVisibilityOrganization)
}

// callerTeamIDs returns the set of teams within an organization that a user belongs to.
// Used to decide which secret teams' access rows that user is allowed to see.
func callerTeamIDs(ctx context.Context, rbacService *rbac.Service, userID, orgID uuid.UUID) (map[uuid.UUID]bool, error) {
	teams, err := rbacService.TeamsInOrg(ctx, userID, orgID)
	if err != nil {
		return nil, err
	}
	ids := make(map[uuid.UUID]bool, len(teams))
	for i := range teams {
		ids[teams[i].ID] = true
	}
	return ids, nil
}

// teamAccessVisible is the batch form of rbac.Service.SeesTeam, for a teamViewer that resolved
// the caller's reach once (all teams, or the visible teams plus its own): it reports whether an
// access row's team is among them. The single-team rule lives in rbac.SeesTeam; this keeps the
// same decision for a precomputed viewer. Pass isTeamAdmin/all=true for a caller that sees every
// team.
func teamAccessVisible(team models.Team, memberOf map[uuid.UUID]bool, isTeamAdmin bool) bool {
	if isTeamAdmin {
		return true
	}
	if teamIsOrganizationVisible(team) {
		return true
	}
	return memberOf[team.ID]
}

// Team reads follow the rule Terraform Enterprise documents for its teams API:
//
//	"Any member of an organization can view visible teams and any secret teams they are a
//	 member of. Only organization owners can modify teams or view the full set of secret teams."
//
// and for the secret teams permission, which "modifies existing team management permissions":
// with it, a caller who manages teams, membership or organization access reaches secret teams
// too; without it, those permissions reach visible teams only.
//
// teamViewer is what one caller sees of an organization's teams.
type teamViewer struct {
	all      bool               // sees every team, secret ones included
	memberOf map[uuid.UUID]bool // the teams the caller belongs to; unset when all
}

// newTeamViewer resolves what the caller sees of orgID's teams.
func newTeamViewer(ctx context.Context, rbacService *rbac.Service, userID, orgID uuid.UUID) (teamViewer, error) {
	all, err := rbacService.SeesSecretTeams(ctx, userID, orgID)
	if err != nil || all {
		return teamViewer{all: all}, err
	}
	memberOf, err := callerTeamIDs(ctx, rbacService, userID, orgID)
	return teamViewer{memberOf: memberOf}, err
}

// sees reports whether the caller may know that team exists. A team it does not see is answered
// as a team that does not exist.
func (v teamViewer) sees(team *models.Team) bool {
	return teamAccessVisible(*team, v.memberOf, v.all)
}

// memberTeamIDs lists the teams the caller belongs to.
func (v teamViewer) memberTeamIDs() []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(v.memberOf))
	for id := range v.memberOf {
		ids = append(ids, id)
	}
	return ids
}

// accessRowVisible reports whether the caller sees the team an access row belongs to (rbac.SeesTeam).
// A team's access to a workspace or a project, named by the row's own id, does not exist to anyone
// else, in the organization or outside it: the caller answers it as an id that names nothing,
// before any answer that depends on the row. A failed lookup is answered the same way and logged.
func accessRowVisible(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, team *models.Team) bool {
	sees, err := rbacService.SeesTeam(c.Request.Context(), userID, team)
	if err != nil {
		logger.Warnf("team access: deciding whether user %s sees team %s failed: %v", userID, team.ID, err)
	}
	return err == nil && sees
}

// teamVisibleTo reports whether the caller may read team. When not, it writes the answer a
// missing team gets and returns false.
func teamVisibleTo(c *gin.Context, rbacService *rbac.Service, userID uuid.UUID, team *models.Team) bool {
	viewer, ok := teamViewerForCaller(c, rbacService, userID, team.OrganizationID)
	if !ok {
		return false
	}
	if !viewer.sees(team) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return false
	}
	return true
}

// teamViewerForCaller conceals teams when a lookup by ID could not confirm the caller's visibility.
func teamViewerForCaller(c *gin.Context, rbacService *rbac.Service, userID, orgID uuid.UUID) (teamViewer, bool) {
	ctx := c.Request.Context()
	inOrg, err := rbacService.UserInOrg(ctx, userID, orgID)
	var viewer teamViewer
	if err == nil && inOrg {
		viewer, err = newTeamViewer(ctx, rbacService, userID, orgID)
	}
	if err != nil {
		logger.Warnf("checking team visibility for user %s in organization %s: %v", userID, orgID, err)
	}
	if err != nil || !inOrg {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
		return teamViewer{}, false
	}
	return viewer, true
}

// visibleTeamByID loads a team within the caller's visibility, so a failed association read of a team
// the caller does not see is answered as one that does not exist.
func visibleTeamByID(c *gin.Context, rbacService *rbac.Service, teams *repository.TeamRepository, userID, teamID uuid.UUID) (*repository.TeamWithSSOProvider, bool) {
	ctx := c.Request.Context()
	orgID, err := teams.TeamOrganizationID(ctx, teamID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Team not found")
		return nil, false
	}
	viewer, ok := teamViewerForCaller(c, rbacService, userID, orgID)
	if !ok {
		return nil, false
	}
	team, err := teams.GetVisibleByID(ctx, orgID, teamID, viewer.all, viewer.memberTeamIDs())
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Team not found")
		return nil, false
	}
	return team, true
}

// visibleTeamByName is visibleTeamByID for a team named in an organization. The caller's visibility is
// resolved before the name is looked up, so its failure has one answer for every name.
func visibleTeamByName(c *gin.Context, rbacService *rbac.Service, teams *repository.TeamRepository, userID, orgID uuid.UUID, name string) (*repository.TeamWithSSOProvider, bool) {
	ctx := c.Request.Context()
	inOrg, err := rbacService.UserInOrg(ctx, userID, orgID)
	if err == nil && !inOrg {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Team not found")
		return nil, false
	}
	var viewer teamViewer
	if err == nil {
		viewer, err = newTeamViewer(ctx, rbacService, userID, orgID)
	}
	var team *repository.TeamWithSSOProvider
	if err == nil {
		team, err = teams.GetVisibleByName(ctx, orgID, name, viewer.all, viewer.memberTeamIDs())
	}
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Team not found")
		return nil, false
	}
	return team, true
}
