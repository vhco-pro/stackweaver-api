// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/activity"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

type ActivityHandlerV2 struct {
	activityService *activity.Service
	authService     *auth.Service
	orgRepo         *repository.OrganizationRepository
	workspaceRepo   *repository.WorkspaceRepository
	projectRepo     *repository.ProjectRepository
	orgResolver     middleware.OrgResolver
	rbacService     *rbac.Service
}

func NewActivityHandlerV2(
	activityService *activity.Service,
	authService *auth.Service,
	orgRepo *repository.OrganizationRepository,
	workspaceRepo *repository.WorkspaceRepository,
	projectRepo *repository.ProjectRepository,
	orgResolver middleware.OrgResolver,
	rbacService *rbac.Service,
) *ActivityHandlerV2 {
	return &ActivityHandlerV2{
		activityService: activityService,
		authService:     authService,
		orgRepo:         orgRepo,
		workspaceRepo:   workspaceRepo,
		projectRepo:     projectRepo,
		orgResolver:     orgResolver,
		rbacService:     rbacService,
	}
}

// visibleActivity returns what the caller may read of orgID's activity: nil, which is everything, for
// an owner of the organization, and otherwise what repository.AuditVisibility allows it, each workspace
// and project judged as a single read of it is.
func (h *ActivityHandlerV2) visibleActivity(c *gin.Context, userID, orgID uuid.UUID) (visible *repository.AuditVisibility, err error) {
	ctx := c.Request.Context()
	owner, err := h.rbacService.IsOrgOwner(ctx, userID, orgID)
	if err != nil || owner {
		return visible, err
	}
	v := &repository.AuditVisibility{}
	if _, isBound := boundOrg(c); !isBound {
		v.Own = &userID
	}
	if v.AllResources, err = h.readsEveryResource(c, userID, orgID); err != nil {
		return nil, err
	}
	if !v.AllResources {
		if v.Workspaces, err = h.rbacService.WorkspaceReadScope(ctx, userID, orgID, rbac.PermissionWorkspaceRead); err != nil {
			return nil, err
		}
		if v.Projects, err = h.rbacService.ProjectReadScope(ctx, userID, orgID); err != nil {
			return nil, err
		}
	}
	if v.Membership, err = h.rbacService.CheckOrgManageMembership(ctx, userID, orgID); err != nil || !v.Membership {
		return v, err
	}
	allTeams, teams, err := h.rbacService.VisibleTeamIDs(ctx, userID, orgID)
	if err != nil {
		return nil, err
	}
	v.AllTeams, v.TeamIDs = allTeams, slices.Collect(maps.Keys(teams))
	return v, nil
}

// readsEveryResource reports whether the caller reads every workspace and every project of orgID.
func (h *ActivityHandlerV2) readsEveryResource(c *gin.Context, userID, orgID uuid.UUID) (bool, error) {
	ctx := c.Request.Context()
	workspaces, err := h.rbacService.CheckOrgReadWorkspaces(ctx, userID, orgID)
	if err != nil {
		return false, fmt.Errorf("checking the organization's workspace read: %w", err)
	}
	projects, err := h.rbacService.CheckOrgReadProjects(ctx, userID, orgID)
	if err != nil {
		return false, fmt.Errorf("checking the organization's project read: %w", err)
	}
	return workspaces && projects, nil
}

// requireOrgMembership writes a 403 and returns false when userID is not a member
// of orgID, or a 404 with missing when the request names an object of orgID rather than orgID
// itself. JWT/browser identities bypass the org-resolution wall, so this per-handler check is the
// only defense for them (AUD-139).
//
// This route is agnostic at the org wall because the organization arrives in the query, so an
// api-key caller is first held here to the organizations the wall would let it reach: a token
// bound to one organization reads no other, whatever its owner belongs to.
func (h *ActivityHandlerV2) requireOrgMembership(c *gin.Context, userID, orgID uuid.UUID, missing string) bool {
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(middleware.OrgResolver) (uuid.UUID, error) { return orgID, nil }) {
		return false
	}
	inOrg, err := rbac.UserInOrg(c.Request.Context(), h.orgRepo, userID, orgID)
	if err != nil {
		apierror.Internal(c, "Could not check organization membership", err)
		return false
	}
	if !inOrg {
		if missing != "" {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", missing)
			return false
		}
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You must be a member of this organization")
		return false
	}
	return true
}

// boundOrg returns the organization an organization-bound API key is bound to, and whether the
// caller holds such a key. A session or a user-bound token holds none. A key of that kind without a
// bound organization is reported bound to uuid.Nil, which no organization matches, so it reads
// nothing.
func boundOrg(c *gin.Context) (uuid.UUID, bool) {
	kind, _ := c.Get("token_kind")
	if k, _ := kind.(string); k != models.APIKeyKindOrg {
		return uuid.Nil, false
	}
	bound, _ := c.Get("token_org_id")
	id, _ := bound.(uuid.UUID)
	return id, true
}

// userTokenReach returns, for a user-bound API key, the organizations of the user that the org wall
// lets the key reach, and true: an organization that disables user tokens is left out unless the
// user owns it, as on that organization's own routes. A session or an organization-bound key is
// not restricted here and gets false.
func (h *ActivityHandlerV2) userTokenReach(c *gin.Context, userID uuid.UUID) ([]uuid.UUID, bool, error) {
	kind, _ := c.Get("token_kind")
	if k, _ := kind.(string); k != models.APIKeyKindUser {
		return nil, false, nil
	}
	orgs, err := h.orgRepo.WithContext(c.Request.Context()).ListByUser(userID)
	if err != nil {
		return nil, true, fmt.Errorf("listing the user's organizations: %w", err)
	}
	ids := make([]uuid.UUID, 0, len(orgs))
	for _, o := range orgs {
		if middleware.TokenMayReachOrg(c, h.orgResolver, o.ID) {
			ids = append(ids, o.ID)
		}
	}
	return ids, true, nil
}

// legacyScope is D3's rule for the legacy rows of a read of orgID: that organization's legacy rows when
// the caller can read every workspace and every project of it, none otherwise. It is decided here,
// never inferred from whether a visibility filter was set.
func (h *ActivityHandlerV2) legacyScope(c *gin.Context, userID, orgID uuid.UUID) (repository.LegacyScope, error) {
	all, err := h.readsEveryResource(c, userID, orgID)
	if err != nil {
		return repository.LegacyScope{}, err
	}
	if all {
		return repository.LegacyScope{OrganizationID: &orgID}, nil
	}
	return repository.LegacyScope{None: true}, nil
}

// scopeToBoundOrg holds an organization-bound key's own-activity read to its organization, judged as
// an organization filter is, so the key never reads its creator's activity in another organization.
// It returns that organization and its visibility, or writes the refusal and returns false.
func (h *ActivityHandlerV2) scopeToBoundOrg(c *gin.Context, userID uuid.UUID, orgID *uuid.UUID) (*uuid.UUID, *repository.AuditVisibility, bool) {
	bound, isBound := boundOrg(c)
	if !isBound {
		return orgID, nil, true
	}
	if orgID == nil {
		orgID = &bound
	}
	if !h.requireOrgMembership(c, userID, *orgID, "") {
		return nil, nil, false
	}
	if _, err := h.orgRepo.GetByID(*orgID); err != nil {
		jsonapi.WriteLookupError(c, err, "Organization not found")
		return nil, nil, false
	}
	visible, err := h.visibleActivity(c, userID, *orgID)
	if err != nil {
		apierror.Internal(c, "Could not check permissions", err)
		return nil, nil, false
	}
	return orgID, visible, true
}

// ListActivities handles GET /api/v2/activities
func (h *ActivityHandlerV2) ListActivities(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// page[number] and page[size], as every other collection reads them (#858, D6).
	page, pageSize := jsonapi.PageParams(c, 50, 100)

	userID, ok := jsonapi.OptionalUUIDFilter(c, "user_id", c.Query("user_id"))
	if !ok {
		return
	}
	orgID, ok := jsonapi.OptionalUUIDFilter(c, "organization_id", c.Query("organization_id"))
	if !ok {
		return
	}

	var workspaceID *string
	if c.Query("workspace_id") != "" {
		workspaceIDStr := c.Query("workspace_id")
		workspaceID = &workspaceIDStr
	}

	// AUD-139: authorize the requested scope. Attacker-supplied
	// organization_id/workspace_id/user_id filters previously widened the query
	// past the caller's own rows with no membership check, exposing another
	// tenant's audit trail. A caller may only read activity they are authorized
	// for: an org/workspace they belong to, or (absent any org/workspace scope)
	// their own rows.
	//
	// The legacy rows, the history from before the hash chain, are narrower (audit feature 1a, D3): a
	// read of an organization, through a filter or an organization key, lists them only for a caller
	// with whole-organization read and only those that store that organization.
	var legacyOrg *uuid.UUID    // the organization the read resolves, when it resolves one
	var workspaceOrg *uuid.UUID // the organization of the workspace filter's workspace
	legacyConflict := false     // the workspace and the organization filter name different organizations
	if workspaceID != nil {
		workspace, err := h.workspaceRepo.GetByID(*workspaceID)
		if err != nil {
			jsonapi.WriteLookupError(c, err, "Workspace not found")
			return
		}
		project, err := h.projectRepo.GetByID(workspace.ProjectID)
		if err != nil {
			apierror.Internal(c, "Could not resolve workspace organization", err)
			return
		}
		if !h.requireOrgMembership(c, user.ID, project.OrganizationID, "Workspace not found") {
			return
		}
		canRead, err := h.rbacService.CheckWorkspacePermission(c.Request.Context(), user.ID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
		if err != nil {
			apierror.Internal(c, "Could not check workspace permissions", err)
			return
		}
		if !canRead {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to read this workspace")
			return
		}
		workspaceOrg = &project.OrganizationID
		legacyOrg = workspaceOrg
	}
	// An organization's activity names its workspaces, projects, teams and credentials, so a read of it
	// holds only what the caller may know.
	var visible *repository.AuditVisibility
	if orgID != nil {
		if !h.requireOrgMembership(c, user.ID, *orgID, "") {
			return
		}
		if _, err := h.orgRepo.GetByID(*orgID); err != nil {
			jsonapi.WriteLookupError(c, err, "Organization not found")
			return
		}
		if visible, err = h.visibleActivity(c, user.ID, *orgID); err != nil {
			apierror.Internal(c, "Could not check permissions", err)
			return
		}
		if legacyOrg != nil && *legacyOrg != *orgID {
			legacyConflict = true
		}
		legacyOrg = orgID
	} else if workspaceOrg != nil {
		if visible, err = h.visibleActivity(c, user.ID, *workspaceOrg); err != nil {
			jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
			return
		}
	}
	// With no authorized org/workspace scope, a caller may only see their own
	// rows - this both preserves the "my activities" default and prevents a bare
	// user_id filter from reading another user's activity.
	// An organization-bound key reads its maker's rows in its organization, as far as the key may.
	var own *uuid.UUID
	if orgID == nil && workspaceID == nil {
		if _, isBound := boundOrg(c); isBound {
			userID = &user.ID
			if orgID, visible, ok = h.scopeToBoundOrg(c, user.ID, nil); !ok {
				return
			}
			legacyOrg = orgID
		} else {
			userID, own = nil, &user.ID
		}
	}

	reach, restricted, err := h.userTokenReach(c, user.ID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	var legacy repository.LegacyScope
	switch {
	case legacyConflict:
		legacy = repository.LegacyScope{None: true}
	case legacyOrg != nil:
		if legacy, err = h.legacyScope(c, user.ID, *legacyOrg); err != nil {
			apierror.Internal(c, "Failed to check permissions", err)
			return
		}
	}

	// Every event about a workspace stores the workspace's organization, so naming it leaves out no row
	// and lets the read use the organization's index.
	if orgID == nil {
		orgID = workspaceOrg
	}
	filters := repository.AuditLogFilters{
		Legacy:                legacy,
		RestrictOrganizations: restricted,
		OrganizationIDs:       reach,
		UserID:                userID,
		Own:                   own,
		OrganizationID:        orgID,
		WorkspaceID:           workspaceID,
		Visible:               visible,
		Action:                c.Query("action"),
		ResourceType:          c.Query("resource_type"),
	}

	activities, total, err := h.activityService.GetActivities(c.Request.Context(), filters, pageSize, jsonapi.Offset(page, pageSize))
	if err != nil {
		apierror.Internal(c, "Could not read activities", err)
		return
	}

	activitiesData, err := h.activityResources(c, user, orgID, visible, activities)
	if err != nil {
		apierror.Internal(c, "Failed to read who acted", err)
		return
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, activitiesData, jsonapi.NewPaginationMeta(page, pageSize, total))
}

// GetRecentActivities handles GET /api/v2/activities/recent
func (h *ActivityHandlerV2) GetRecentActivities(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	limitStr := c.DefaultQuery("limit", "10")
	limit, _ := strconv.Atoi(limitStr)
	if limit > 50 {
		limit = 50
	}
	if limit < 1 {
		limit = 10
	}

	orgID, ok := jsonapi.OptionalUUIDFilter(c, "organization_id", c.Query("organization_id"))
	if !ok {
		return
	}

	// Recent activity is the caller's own rows. An organization-bound key reads only those in its
	// organization, as visible to it, and a user-bound key only those in organizations it may reach.
	var activities []repository.ActivityRow
	var total int64
	var namedIn *uuid.UUID // the organization whose people the caller's rights may name, when the read has one
	var visible *repository.AuditVisibility
	reach, restricted, err := h.userTokenReach(c, user.ID)
	if err != nil {
		apierror.Internal(c, "Failed to check permissions", err)
		return
	}
	if _, isBound := boundOrg(c); isBound {
		scoped, scopedVisible, ok := h.scopeToBoundOrg(c, user.ID, orgID)
		if !ok {
			return
		}
		namedIn, visible = scoped, scopedVisible
		legacy, scopeErr := h.legacyScope(c, user.ID, *scoped)
		if scopeErr != nil {
			apierror.Internal(c, "Failed to check permissions", scopeErr)
			return
		}
		activities, total, err = h.activityService.GetActivities(c.Request.Context(), repository.AuditLogFilters{UserID: &user.ID, OrganizationID: scoped, Visible: visible, Legacy: legacy}, limit, 0)
	} else if restricted {
		if orgID != nil && !h.requireOrgMembership(c, user.ID, *orgID, "") {
			return
		}
		activities, total, err = h.activityService.GetActivities(c.Request.Context(), repository.AuditLogFilters{Own: &user.ID, OrganizationID: orgID, RestrictOrganizations: true, OrganizationIDs: reach}, limit, 0)
	} else {
		activities, total, err = h.activityService.GetRecentActivities(c.Request.Context(), &user.ID, orgID, limit)
	}
	if err != nil {
		apierror.Internal(c, "Could not read activities", err)
		return
	}

	activitiesData, err := h.activityResources(c, user, namedIn, visible, activities)
	if err != nil {
		apierror.Internal(c, "Failed to read who acted", err)
		return
	}

	// A top-N view, so one page of `limit` with a total-count describing everything that matched
	// the filters. Note this route reports the standard six-member block while its sibling
	// /api/v2/activities keeps the offset-style one by owner decision in #756 - the two are
	// deliberately different and the census test records both.
	jsonapi.WriteDocumentMeta(c, http.StatusOK, activitiesData, jsonapi.NewPaginationMeta(1, limit, total))
}

// activityResources renders rows with who acted, as far as the caller may know. orgID is the organization
// the caller was authorized to read, nil for a person's own log, and visible what it reads of that
// organization, nil for an owner:
//   - an owner sees the name of everybody, and of the keys of the organization and its teams;
//   - who manages membership sees the people the members page lists;
//   - any other person sees only their own name. A key has none, and does not see its maker's.
//
// Who is not in the organization, or has no account, is a former member, said only to who may see the
// members. All people of a page are read at once.
func (h *ActivityHandlerV2) activityResources(c *gin.Context, caller *models.User, orgID *uuid.UUID, visible *repository.AuditVisibility, rows []repository.ActivityRow) ([]jsonapi.Resource[ActivityAttributes], error) {
	owner := orgID != nil && visible == nil
	var people map[uuid.UUID]repository.OrganizationPerson
	if owner || (orgID != nil && visible.Membership) {
		ids := map[uuid.UUID]struct{}{}
		for i := range rows {
			if id, isPerson := personActed(&rows[i]); isPerson {
				ids[id] = struct{}{}
			}
		}
		var err error
		if people, err = h.orgRepo.People(c.Request.Context(), *orgID, slices.Collect(maps.Keys(ids))); err != nil {
			return nil, err
		}
	}
	kind, _ := c.Get("token_kind")
	tokenKind, _ := kind.(string)
	isPerson := tokenKind == "" || tokenKind == models.APIKeyKindUser

	out := make([]jsonapi.Resource[ActivityAttributes], len(rows))
	for i := range rows {
		attrs := activityAttributes(&rows[i])
		if id, acted := personActed(&rows[i]); acted {
			person, found := people[id]
			switch {
			case found && (owner || person.Listed):
				attrs.ActorName, attrs.ActorEmail = person.Name, person.Email
			case isPerson && id == caller.ID:
				attrs.ActorName, attrs.ActorEmail = caller.Name, caller.Email
			case people != nil && !found:
				attrs.ActorFormerMember = true
			}
		} else if k := deref(rows[i].TokenKind); owner && (k == "org" || k == "team") {
			attrs.ActorName = deref(rows[i].ActorDisplay)
		}
		out[i] = jsonapi.Resource[ActivityAttributes]{ID: rows[i].ID.String(), Type: "activity", Attributes: attrs}
	}
	return out, nil
}

// personActed returns the user who caused an event in the browser or with a personal token, and whether
// one did. Any other event may name a user too: the maker of a key, or whom the system acted on.
func personActed(row *repository.ActivityRow) (uuid.UUID, bool) {
	kind := deref(row.ActorType)
	byPerson := kind == "" || kind == "user" || (kind == "token" && deref(row.TokenKind) == "user")
	if row.UserID == nil || !byPerson {
		return uuid.Nil, false
	}
	return *row.UserID, true
}

// activityAttributes renders a row without who acted beyond the recorded identifiers.
func activityAttributes(act *repository.ActivityRow) ActivityAttributes {
	attrs := ActivityAttributes{
		Action:       act.Action,
		ResourceType: act.ResourceType,
		Details:      act.Details,
		CreatedAt:    jsonapi.FormatTime(act.CreatedAt),
		ActorType:    deref(act.ActorType),
		PreChain:     act.PreChain,
	}
	if act.ResourceID != nil {
		attrs.ResourceID = renderResourceID(*act.ResourceID)
	}
	if act.UserID != nil {
		attrs.UserID = act.UserID.String()
	}
	if act.OrganizationID != nil {
		attrs.OrganizationID = act.OrganizationID.String()
	}
	if act.ProjectID != nil {
		attrs.ProjectID = act.ProjectID.String()
	}
	if act.WorkspaceID != nil {
		attrs.WorkspaceID = act.WorkspaceID.String()
	}
	return attrs
}

// renderResourceID renders a stored resource identifier as the activity feed always has (D1): a value
// uuid.Parse accepts in lowercase canonical form, an empty one as the zero UUID, and any other value
// verbatim. A null identifier is left out of the response by its caller.
func renderResourceID(stored string) string {
	if stored == "" {
		return uuid.Nil.String()
	}
	if id, err := uuid.Parse(stored); err == nil {
		return id.String()
	}
	return stored
}
