// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type TeamWorkspaceAccessHandlerV2 struct {
	teamRepo      *repository.TeamRepository
	workspaceRepo *repository.WorkspaceRepository
	projectRepo   *repository.ProjectRepository
	orgRepo       *repository.OrganizationRepository
	authService   *auth.Service
	rbacService   *rbac.Service
	// orgResolver answers the org wall's questions for the TFE-shaped routes whose
	// target arrives in the body or a filter param rather than the URL (#806).
	orgResolver middleware.OrgResolver
}

func NewTeamWorkspaceAccessHandlerV2(
	teamRepo *repository.TeamRepository,
	workspaceRepo *repository.WorkspaceRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	orgResolver middleware.OrgResolver,
) *TeamWorkspaceAccessHandlerV2 {
	return &TeamWorkspaceAccessHandlerV2{
		teamRepo:      teamRepo,
		workspaceRepo: workspaceRepo,
		projectRepo:   projectRepo,
		orgRepo:       orgRepo,
		authService:   authService,
		rbacService:   rbacService,
		orgResolver:   orgResolver,
	}
}

type CreateTeamWorkspaceAccessRequestV2 struct {
	Data struct {
		Type          string                   `json:"type" binding:"required"`
		Attributes    teamWorkspaceAccessInput `json:"attributes"`
		Relationships struct {
			Team struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"team"`
			Workspace struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"workspace,omitempty"` // TFE-compatible: workspace in relationships
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

type UpdateTeamWorkspaceAccessRequestV2 struct {
	Data struct {
		ID         string                   `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string                   `json:"type" binding:"required"`
		Attributes teamWorkspaceAccessInput `json:"attributes"`
	} `json:"data" binding:"required"`
}

type teamWorkspaceAccessInput struct {
	Access           *string `json:"access,omitempty"`
	Runs             *string `json:"runs,omitempty"`
	Variables        *string `json:"variables,omitempty"`
	StateVersions    *string `json:"state-versions,omitempty"`
	SentinelMocks    *string `json:"sentinel-mocks,omitempty"`
	WorkspaceLocking *bool   `json:"workspace-locking,omitempty"`
	RunTasks         *bool   `json:"run-tasks,omitempty"`
}

var errFixedTeamGrant = errors.New("the grant has a fixed access level")

func checkTeamGrantChoice(name string, value *string, allowed ...string) error {
	if value != nil && !slices.Contains(allowed, *value) {
		return fmt.Errorf("%s must be one of: %s", name, strings.Join(allowed, ", "))
	}
	return nil
}

func checkTeamGrantLevel(level *string, custom bool, allowed ...string) error {
	if err := checkTeamGrantChoice("access", level, allowed...); err != nil {
		return err
	}
	if level != nil && *level != "custom" && custom {
		return errors.New("custom permissions require access to be 'custom'")
	}
	return nil
}

func writeTeamGrantError(c *gin.Context, err error) {
	if errors.Is(err, errFixedTeamGrant) {
		jsonapi.WriteError(c, http.StatusConflict, "Conflict", "This grant has a fixed access level. Reopen the grant to see its current access.")
		return
	}
	jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", err.Error())
}

func (in teamWorkspaceAccessInput) apply(access *models.TeamWorkspaceAccess, creating bool) error {
	level := ""
	if in.Access != nil {
		level = *in.Access
	}
	custom := in.Runs != nil || in.Variables != nil || in.StateVersions != nil ||
		in.SentinelMocks != nil || in.WorkspaceLocking != nil || in.RunTasks != nil
	if err := checkTeamGrantLevel(in.Access, custom, "admin", "read", "plan", "write", "custom"); err != nil {
		return err
	}
	if level == "" && !custom {
		if creating {
			return errors.New("access or custom permissions are required")
		}
		return nil
	}
	if level != "" && level != "custom" {
		access.Access = &level
		access.Runs, access.Variables, access.StateVersions = nil, nil, nil
		access.SentinelMocks, access.WorkspaceLocking, access.RunTasks = nil, nil, nil
		return nil
	}
	fixed := access.Access != nil && *access.Access != "custom"
	if fixed && level != "custom" {
		return errFixedTeamGrant
	}
	if err := errors.Join(
		checkTeamGrantChoice("runs", in.Runs, "read", "plan", "apply"),
		checkTeamGrantChoice("variables", in.Variables, "none", "read", "write"),
		checkTeamGrantChoice("state-versions", in.StateVersions, "none", "read-outputs", "read", "write"),
		checkTeamGrantChoice("sentinel-mocks", in.SentinelMocks, "none", "read"),
	); err != nil {
		return err
	}
	if creating || fixed {
		defaults := defaultTeamWorkspacePermissions()
		access.Access = nil
		access.Runs, access.Variables, access.StateVersions = &defaults.Runs, &defaults.Variables, &defaults.StateVersions
		access.SentinelMocks, access.WorkspaceLocking, access.RunTasks = &defaults.SentinelMocks, &defaults.WorkspaceLocking, &defaults.RunTasks
	}
	access.Runs = cmp.Or(in.Runs, access.Runs)
	access.Variables = cmp.Or(in.Variables, access.Variables)
	access.StateVersions = cmp.Or(in.StateVersions, access.StateVersions)
	access.SentinelMocks = cmp.Or(in.SentinelMocks, access.SentinelMocks)
	access.WorkspaceLocking = cmp.Or(in.WorkspaceLocking, access.WorkspaceLocking)
	access.RunTasks = cmp.Or(in.RunTasks, access.RunTasks)
	return nil
}

func defaultTeamWorkspacePermissions() TeamWorkspacePermissions {
	return TeamWorkspacePermissions{
		Runs:          "read",
		Variables:     "none",
		StateVersions: "none",
		SentinelMocks: "none",
	}
}

// formatTeamWorkspaceAccessResponse formats a team workspace access in TFE-compatible JSON:API format
// TFE uses type "team-workspaces" (not "team-workspace-accesses")
func formatTeamWorkspaceAccessResponse(access *models.TeamWorkspaceAccess) jsonapi.Resource[TeamWorkspaceAccessAttributes] {
	attributes := TeamWorkspaceAccessAttributes{Access: "custom"}
	if access.Access == nil || *access.Access == "custom" {
		defaults := defaultTeamWorkspacePermissions()
		attributes.TeamWorkspacePermissions = TeamWorkspacePermissions{
			Runs:             *cmp.Or(access.Runs, new("")),
			Variables:        *cmp.Or(access.Variables, &defaults.Variables),
			StateVersions:    *cmp.Or(access.StateVersions, &defaults.StateVersions),
			SentinelMocks:    *cmp.Or(access.SentinelMocks, &defaults.SentinelMocks),
			WorkspaceLocking: *cmp.Or(access.WorkspaceLocking, &defaults.WorkspaceLocking),
			RunTasks:         *cmp.Or(access.RunTasks, &defaults.RunTasks),
		}
	} else {
		attributes.Access = *access.Access
		attributes.TeamWorkspacePermissions = fixedWorkspacePermissions(attributes.Access)
	}

	return jsonapi.Resource[TeamWorkspaceAccessAttributes]{
		ID:         access.ID.String(),
		Type:       "team-workspaces", // TFE uses "team-workspaces" as the resource type
		Attributes: attributes,
		Relationships: TeamAndWorkspaceRelationships{
			Team:      jsonapi.ToOne(access.TeamID.String(), "teams"),
			Workspace: jsonapi.ToOne(access.WorkspaceID, "workspaces"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/team-workspaces/" + access.ID.String(), // TFE-compatible self link
		},
	}
}

// Fixed levels report Stackweaver's grants, including its Sentinel mocks mapping.
func fixedWorkspacePermissions(level string) TeamWorkspacePermissions {
	grants := rbac.WorkspaceLevelPermissions(level)
	permissions := TeamWorkspacePermissions{
		Variables: "none", StateVersions: "none", SentinelMocks: "none",
		WorkspaceLocking: grants[rbac.PermissionWorkspaceLocking],
		RunTasks:         grants[rbac.PermissionRunTasks],
	}
	switch {
	case grants[rbac.PermissionRunWrite]:
		permissions.Runs = "apply"
	case grants[rbac.PermissionRuns]:
		permissions.Runs = "plan"
	case grants[rbac.PermissionRunRead]:
		permissions.Runs = "read"
	}
	switch {
	case grants[rbac.PermissionFullStateWrite]:
		permissions.StateVersions = "write"
	case grants[rbac.PermissionFullStateRead]:
		permissions.StateVersions = "read"
	}
	if grants[rbac.PermissionVariables] {
		permissions.Variables = "read"
		if grants[rbac.PermissionWorkspaceWrite] {
			permissions.Variables = "write"
		}
	}
	if grants[rbac.PermissionSentinelMocks] {
		permissions.SentinelMocks = "read"
	}
	return permissions
}

// List lists team access for a workspace
// GET /api/v2/team-workspaces?filter[workspace][id]=ws-... (TFE-compatible)
// GET /api/v2/workspaces/:id/relationships/team-access (legacy)
func (h *TeamWorkspaceAccessHandlerV2) List(c *gin.Context) {
	workspaceID := c.Query("filter[workspace][id]")
	if workspaceID == "" {
		workspaceID = c.Param("id")
	}
	h.list(c, workspaceID, false)
}

func (h *TeamWorkspaceAccessHandlerV2) ListEffective(c *gin.Context) {
	h.list(c, c.Param("id"), true)
}

func (h *TeamWorkspaceAccessHandlerV2) list(c *gin.Context, workspaceID string, effective bool) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Verify workspace exists
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Token-side authorization (#806). The TFE shape of this route carries its target in
	// the request body / a filter param, so the wall classified it agnostic and resolved
	// no org - neither the token's org binding nor its scope was checked. The
	// authorization below answers "may this USER do this?", so without this an
	// org-A-bound token reaches any org-B its owner belongs to.
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(middleware.OrgResolver) (uuid.UUID, error) {
		return org.ID, nil
	}) {
		return
	}

	// Verify user has access to the organization (team-based)
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil || !inOrg {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You must be a member of this organization (via team membership)", "Workspace not found")
		return
	}

	// Callers who see every secret team see every access row; everyone else sees rows for
	// organization-visible teams plus secret teams they belong to, of a workspace they can read.
	// See team_access_visibility.go for the TFE rule this implements.
	viewer, ok := h.teamAccessReader(c, user.ID, org.ID, workspace)
	if !ok {
		return
	}

	if effective {
		writeEffectiveTeamAccess(c, h.teamRepo, viewer, org.ID, project.ID, workspace.ID)
		return
	}

	// Get team access for workspace
	accessList, err := h.teamRepo.GetWorkspaceAccess(workspaceID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team access")
		return
	}

	// Format response, hiding rows the caller is not entitled to see
	data := make([]jsonapi.Resource[TeamWorkspaceAccessAttributes], 0, len(accessList))
	for i := range accessList {
		if !viewer.sees(&accessList[i].Team) {
			continue
		}
		data = append(data, formatTeamWorkspaceAccessResponse(&accessList[i]))
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// Create creates team access for a workspace
// POST /api/v2/team-workspaces (TFE-compatible - team and workspace in relationships)
// POST /api/v2/workspaces/:id/relationships/team-access (legacy - workspace ID in URL)
func (h *TeamWorkspaceAccessHandlerV2) Create(c *gin.Context) {
	// Legacy: workspace ID comes from URL param
	// TFE-compatible: workspace ID comes from relationships
	workspaceID := c.Param("id") // May be empty for TFE route

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	var req CreateTeamWorkspaceAccessRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Validate JSON:API format
	// TFE uses "team-workspaces" as the type, but we also accept "team-workspace-accesses" for backward compatibility
	if req.Data.Type != "team-workspaces" && req.Data.Type != "team-workspace-accesses" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'team-workspaces' or 'team-workspace-accesses'")
		return
	}

	// Get team ID from relationships
	// TFE-compatible: team and workspace are in relationships
	// Legacy: workspace ID is in URL param, only team is in relationships
	var teamIDStr string
	var workspaceIDFromReq string

	if req.Data.Relationships.Team.Data.ID != "" {
		teamIDStr = req.Data.Relationships.Team.Data.ID
	}

	// Check if workspace is in relationships (TFE-compatible format)
	if req.Data.Relationships.Workspace.Data.ID != "" {
		workspaceIDFromReq = req.Data.Relationships.Workspace.Data.ID
	}

	// If workspace is in relationships, use it; otherwise use URL param (legacy)
	if workspaceIDFromReq != "" {
		workspaceID = workspaceIDFromReq
	} else if workspaceID == "" {
		// Neither URL param nor relationships provided
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Workspace must be provided either in URL or relationships")
		return
	}

	// Verify workspace exists
	workspace, err := h.workspaceRepo.GetByID(workspaceID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Token-side authorization (#806). The TFE shape of this route carries its target in
	// the request body / a filter param, so the wall classified it agnostic and resolved
	// no org - neither the token's org binding nor its scope was checked. The
	// authorization below answers "may this USER do this?", so without this an
	// org-A-bound token reaches any org-B its owner belongs to.
	if !middleware.AuthorizeBodyResolvedOrg(c, h.orgResolver, func(middleware.OrgResolver) (uuid.UUID, error) {
		return org.ID, nil
	}) {
		return
	}

	// Check if user has permission to manage teams (team workspace access requires team management permission)
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only organization admins can manage team workspace access", "Workspace not found")
		return
	}
	// Managing teams decides who is on one; what a team may do to a workspace is its administrators' call.
	admin, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !admin {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only administrators of this workspace can change a team's access to it", "Workspace not found")
		return
	}

	if teamIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "team relationship is required")
		return
	}

	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	// The team is one of the workspace's organization; one of another organization is answered
	// as one that does not exist.
	// Granting a team access takes seeing the team (team_access_visibility.go).
	team, ok := visibleTeamByID(c, h.rbacService, h.teamRepo, user.ID, teamID)
	if !ok {
		return
	}
	if team.OrganizationID != org.ID {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Team not found")
		return
	}

	accessEntry := &models.TeamWorkspaceAccess{TeamID: teamID, WorkspaceID: workspaceID}
	if err := req.Data.Attributes.apply(accessEntry, true); err != nil {
		writeTeamGrantError(c, err)
		return
	}

	// Check if access already exists
	existingAccess, _ := h.teamRepo.GetWorkspaceAccessByTeamAndWorkspace(teamID, workspaceID)
	if existingAccess != nil {
		jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Team has already been assigned to this workspace")
		return
	}

	// Create access entry
	if err := h.teamRepo.WithContext(c.Request.Context()).CreateWorkspaceAccess(accessEntry); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusUnprocessableEntity, "Unprocessable Entity", "Team has already been assigned to this workspace")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not create team workspace access")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatTeamWorkspaceAccessResponse(accessEntry))
}

// accessFromRoute loads the team workspace access a by-id request addresses. Two route shapes
// share the by-id handlers and name their parameters differently:
//
//	/api/v2/team-workspaces/:id                                    :id is the access (TFE)
//	/api/v2/workspaces/:id/relationships/team-access/:access_id    :id is the workspace
//
// Get, Update and Delete all resolve the access here, so they cannot disagree about which
// parameter holds it. The workspace-scoped shape names a workspace, and an access of another
// workspace is not found under it; the TFE shape names none, so there is nothing to compare.
//
// When there is no access to return, the response has been written and ok is false.
func (h *TeamWorkspaceAccessHandlerV2) accessFromRoute(c *gin.Context, userID uuid.UUID) (access *models.TeamWorkspaceAccess, ok bool) {
	accessIDStr, workspaceID := c.Param("id"), ""
	if scoped := c.Param("access_id"); scoped != "" {
		accessIDStr, workspaceID = scoped, c.Param("id")
	}

	accessID, err := uuid.Parse(accessIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid access ID format")
		return nil, false
	}

	access, err = h.teamRepo.GetWorkspaceAccessByID(accessID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Team workspace access not found")
		return nil, false
	}

	if workspaceID != "" && access.WorkspaceID != workspaceID {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return nil, false
	}
	if !accessRowVisible(c, h.rbacService, userID, &access.Team) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return nil, false
	}

	return access, true
}

// teamAccessReader decides whether the caller may read the team access of workspace: a caller
// who can manage teams may, as may anyone who can read the workspace. It returns what the caller
// sees of the organization's teams, which decides the rows shown (team_access_visibility.go). It
// writes the JSON:API error and returns false when refused.
func (h *TeamWorkspaceAccessHandlerV2) teamAccessReader(c *gin.Context, userID, orgID uuid.UUID, workspace *models.Workspace) (viewer teamViewer, ok bool) {
	ctx := c.Request.Context()
	if isTeamAdmin, err := h.rbacService.CheckOrgManageTeams(ctx, userID, orgID); err != nil || !isTeamAdmin {
		canRead, err := h.rbacService.CheckWorkspacePermission(ctx, userID, workspace.ID, rbac.PermissionWorkspaceRead, workspace.ProjectID)
		if err != nil || !canRead {
			jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You do not have permission to read this workspace")
			return teamViewer{}, false
		}
	}
	viewer, err := newTeamViewer(ctx, h.rbacService, userID, orgID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team memberships")
		return teamViewer{}, false
	}
	return viewer, true
}

// Get retrieves a team workspace access by ID
// GET /api/v2/team-workspaces/:id (TFE-compatible)
// GET /api/v2/workspaces/:id/relationships/team-access/:access_id (legacy)
func (h *TeamWorkspaceAccessHandlerV2) Get(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Verify workspace exists and user has access
	workspace, err := h.workspaceRepo.GetByID(access.WorkspaceID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workspace not found")
		return
	}

	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil || !inOrg {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "You must be a member of this organization (via team membership)", "Team workspace access not found")
		return
	}
	// The same rule as the listing: a workspace the caller can read, and a team it may see.
	viewer, ok := h.teamAccessReader(c, user.ID, org.ID, workspace)
	if !ok {
		return
	}
	if !viewer.sees(&access.Team) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatTeamWorkspaceAccessResponse(access))
}

// Update updates team workspace access
// PATCH /api/v2/team-workspaces/:id (TFE-compatible)
// PATCH /api/v2/workspaces/:id/relationships/team-access/:access_id (legacy)
func (h *TeamWorkspaceAccessHandlerV2) Update(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Get workspace to get project ID
	workspace, err := h.workspaceRepo.GetByID(access.WorkspaceID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	var req UpdateTeamWorkspaceAccessRequestV2
	bindErr := c.ShouldBindJSON(&req)
	updated, err := h.teamRepo.WithContext(c.Request.Context()).EditWorkspaceAccess(access,
		func(tx *gorm.DB, current *models.TeamWorkspaceAccess) bool {
			permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(tx),
				repository.NewTeamRepository(tx), repository.NewProjectRepository(tx))
			return applyTeamWorkspaceAccessPatch(c, permissions, user.ID, org.ID, workspace, current, req, bindErr)
		})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team workspace access not found")
		return
	}
	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not update team workspace access")
		return
	}
	if updated != nil {
		jsonapi.WriteDocument(c, http.StatusOK, formatTeamWorkspaceAccessResponse(updated))
	}
}

func applyTeamWorkspaceAccessPatch(c *gin.Context, permissions *rbac.Service, userID, orgID uuid.UUID,
	workspace *models.Workspace, access *models.TeamWorkspaceAccess, req UpdateTeamWorkspaceAccessRequestV2, bindErr error,
) bool {
	// Check if user has permission to manage teams (team workspace access requires team management permission)
	hasPermission, err := permissions.CheckOrgManageTeams(c.Request.Context(), userID, orgID)
	if err != nil || !hasPermission {
		apierror.RefuseInProject(c, permissions, userID, workspace.ProjectID, "Only organization admins can update team workspace access", "Team workspace access not found")
		return false
	}
	// Managing teams decides who is on one; what a team may do to a workspace is its administrators' call.
	admin, err := permissions.CheckWorkspaceAdminPermission(c.Request.Context(), userID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !admin {
		apierror.RefuseInProject(c, permissions, userID, workspace.ProjectID, "Only administrators of this workspace can change a team's access to it", "Team workspace access not found")
		return false
	}

	if bindErr != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", bindErr.Error())
		return false
	}

	// Validate JSON:API format
	// TFE uses "team-workspaces" as the type, but we also accept "team-workspace-accesses" for backward compatibility
	if req.Data.Type != "team-workspaces" && req.Data.Type != "team-workspace-accesses" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'team-workspaces' or 'team-workspace-accesses'")
		return false
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, access.ID) {
		return false
	}

	if err := req.Data.Attributes.apply(access, false); err != nil {
		writeTeamGrantError(c, err)
		return false
	}

	return true
}

// Delete deletes team workspace access
// DELETE /api/v2/team-workspaces/:id (TFE-compatible)
// DELETE /api/v2/workspaces/:id/relationships/team-access/:access_id (legacy)
func (h *TeamWorkspaceAccessHandlerV2) Delete(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Get workspace to get project ID
	workspace, err := h.workspaceRepo.GetByID(access.WorkspaceID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Workspace not found")
		return
	}

	// Get organization for authorization check
	project, err := h.projectRepo.GetByID(workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve project")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Check if user has permission to manage teams (team workspace access requires team management permission)
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only organization admins can delete team workspace access", "Team workspace access not found")
		return
	}
	// Managing teams decides who is on one; what a team may do to a workspace is its administrators' call.
	admin, err := h.rbacService.CheckWorkspaceAdminPermission(c.Request.Context(), user.ID, workspace.ID, workspace.ProjectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !admin {
		apierror.RefuseInProject(c, h.rbacService, user.ID, workspace.ProjectID, "Only administrators of this workspace can change a team's access to it", "Team workspace access not found")
		return
	}

	if err := h.teamRepo.DeleteWorkspaceAccess(access.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete team workspace access")
		return
	}

	c.Status(http.StatusNoContent)
}
