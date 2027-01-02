// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"cmp"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

type TeamProjectAccessHandlerV2 struct {
	teamRepo    *repository.TeamRepository
	projectRepo *repository.ProjectRepository
	orgRepo     *repository.OrganizationRepository
	authService *auth.Service
	rbacService *rbac.Service
	// orgResolver answers the org wall's questions for the TFE-shaped routes whose
	// target arrives in the body or a filter param rather than the URL (#806).
	orgResolver middleware.OrgResolver
}

func NewTeamProjectAccessHandlerV2(
	teamRepo *repository.TeamRepository,
	projectRepo *repository.ProjectRepository,
	orgRepo *repository.OrganizationRepository,
	authService *auth.Service,
	rbacService *rbac.Service,
	orgResolver middleware.OrgResolver,
) *TeamProjectAccessHandlerV2 {
	return &TeamProjectAccessHandlerV2{
		teamRepo:    teamRepo,
		projectRepo: projectRepo,
		orgRepo:     orgRepo,
		authService: authService,
		rbacService: rbacService,
		orgResolver: orgResolver,
	}
}

type CreateTeamProjectAccessRequestV2 struct {
	Data struct {
		Type          string                 `json:"type" binding:"required"`
		Attributes    teamProjectAccessInput `json:"attributes"`
		Relationships struct {
			Team struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"team"`
			Project struct {
				Data struct {
					ID   string `json:"id"`
					Type string `json:"type"`
				} `json:"data"`
			} `json:"project,omitempty"` // TFE-compatible: project in relationships
		} `json:"relationships"`
	} `json:"data" binding:"required"`
}

type UpdateTeamProjectAccessRequestV2 struct {
	Data struct {
		ID         string                 `json:"id,omitempty" doc:"On PATCH, a nonempty ID must identify the resource selected by the URL."`
		Type       string                 `json:"type" binding:"required"`
		Attributes teamProjectAccessInput `json:"attributes"`
	} `json:"data" binding:"required"`
}

type teamProjectAccessInput struct {
	Access        *string `json:"access,omitempty"`
	ProjectAccess struct {
		Settings     *string `json:"settings,omitempty"`
		Teams        *string `json:"teams,omitempty"`
		VariableSets *string `json:"variable-sets,omitempty"`
	} `json:"project-access,omitempty"`
	WorkspaceAccess struct {
		Runs          *string `json:"runs,omitempty"`
		SentinelMocks *string `json:"sentinel-mocks,omitempty"`
		StateVersions *string `json:"state-versions,omitempty"`
		Variables     *string `json:"variables,omitempty"`
		Create        *bool   `json:"create,omitempty"`
		Locking       *bool   `json:"locking,omitempty"`
		Move          *bool   `json:"move,omitempty"`
		Delete        *bool   `json:"delete,omitempty"`
		RunTasks      *bool   `json:"run-tasks,omitempty"`
	} `json:"workspace-access,omitempty"`
}

func (in teamProjectAccessInput) apply(access *models.TeamProjectAccess, creating bool) error {
	level := ""
	if in.Access != nil {
		level = *in.Access
	}
	p, w := in.ProjectAccess, in.WorkspaceAccess
	custom := p.Settings != nil || p.Teams != nil || p.VariableSets != nil ||
		w.Runs != nil || w.SentinelMocks != nil || w.StateVersions != nil || w.Variables != nil ||
		w.Create != nil || w.Locking != nil || w.Move != nil || w.Delete != nil || w.RunTasks != nil
	if err := checkTeamGrantLevel(in.Access, custom, "admin", "maintain", "write", "read", "custom"); err != nil {
		return err
	}
	if level == "" {
		if creating {
			return errors.New("access is required")
		}
		if !custom {
			return nil
		}
	}
	if level != "" && level != "custom" {
		access.Access = &level
		access.ProjectSettings, access.ProjectTeams, access.ProjectVariableSets = nil, nil, nil
		access.WorkspaceRuns, access.WorkspaceSentinelMocks, access.WorkspaceStateVersions, access.WorkspaceVariables = nil, nil, nil, nil
		access.WorkspaceCreate, access.WorkspaceLocking, access.WorkspaceMove, access.WorkspaceDelete, access.WorkspaceRunTasks = nil, nil, nil, nil, nil
		return nil
	}
	wasCustom := access.Access != nil && *access.Access == "custom"
	if !wasCustom && level != "custom" {
		return errFixedTeamGrant
	}
	if err := errors.Join(
		checkTeamGrantChoice("project-access.settings", p.Settings, "read", "update", "delete"),
		checkTeamGrantChoice("project-access.teams", p.Teams, "none", "read", "manage"),
		checkTeamGrantChoice("project-access.variable-sets", p.VariableSets, "none", "read", "write"),
		checkTeamGrantChoice("workspace-access.runs", w.Runs, "read", "plan", "apply"),
		checkTeamGrantChoice("workspace-access.sentinel-mocks", w.SentinelMocks, "none", "read"),
		checkTeamGrantChoice("workspace-access.state-versions", w.StateVersions, "none", "read-outputs", "read", "write"),
		checkTeamGrantChoice("workspace-access.variables", w.Variables, "none", "read", "write"),
	); err != nil {
		return err
	}
	if !wasCustom {
		access.ProjectSettings, access.ProjectTeams, access.ProjectVariableSets = new("read"), new("none"), new("none")
		access.WorkspaceRuns, access.WorkspaceSentinelMocks = new("read"), new("none")
		access.WorkspaceStateVersions, access.WorkspaceVariables = new("none"), new("none")
		access.WorkspaceCreate, access.WorkspaceLocking, access.WorkspaceMove = new(false), new(false), new(false)
		access.WorkspaceDelete, access.WorkspaceRunTasks = new(false), new(false)
	}
	access.Access = new("custom")
	access.ProjectSettings = cmp.Or(p.Settings, access.ProjectSettings)
	access.ProjectTeams = cmp.Or(p.Teams, access.ProjectTeams)
	access.ProjectVariableSets = cmp.Or(p.VariableSets, access.ProjectVariableSets)
	access.WorkspaceRuns = cmp.Or(w.Runs, access.WorkspaceRuns)
	access.WorkspaceSentinelMocks = cmp.Or(w.SentinelMocks, access.WorkspaceSentinelMocks)
	access.WorkspaceStateVersions = cmp.Or(w.StateVersions, access.WorkspaceStateVersions)
	access.WorkspaceVariables = cmp.Or(w.Variables, access.WorkspaceVariables)
	access.WorkspaceCreate = cmp.Or(w.Create, access.WorkspaceCreate)
	access.WorkspaceLocking = cmp.Or(w.Locking, access.WorkspaceLocking)
	access.WorkspaceMove = cmp.Or(w.Move, access.WorkspaceMove)
	access.WorkspaceDelete = cmp.Or(w.Delete, access.WorkspaceDelete)
	access.WorkspaceRunTasks = cmp.Or(w.RunTasks, access.WorkspaceRunTasks)
	return nil
}

// formatTeamProjectAccessResponse formats a team project access in TFE-compatible JSON:API format
// TFE uses type "team-projects" (not "team-project-accesses")
func formatTeamProjectAccessResponse(access *models.TeamProjectAccess) jsonapi.Resource[TeamProjectAccessAttributes] {
	attributes := TeamProjectAccessAttributes{}

	// Check if we have custom permissions (any permission field is set)
	hasCustomPermissions := access.ProjectSettings != nil || access.ProjectTeams != nil || access.ProjectVariableSets != nil ||
		access.WorkspaceRuns != nil || access.WorkspaceSentinelMocks != nil || access.WorkspaceStateVersions != nil ||
		access.WorkspaceVariables != nil || access.WorkspaceCreate != nil || access.WorkspaceLocking != nil ||
		access.WorkspaceMove != nil || access.WorkspaceDelete != nil || access.WorkspaceRunTasks != nil

	// TFE behavior: If custom permissions are set, access should be "custom"
	// If fixed access level is set, use that
	if hasCustomPermissions || (access.Access != nil && *access.Access == "custom") {
		attributes.Access = "custom"

		projectAccess := &TeamProjectProjectAccess{
			Settings:     "read",
			Teams:        "none",
			VariableSets: "none",
		}
		if access.ProjectSettings != nil {
			projectAccess.Settings = *access.ProjectSettings
		}
		if access.ProjectTeams != nil {
			projectAccess.Teams = *access.ProjectTeams
		}
		if access.ProjectVariableSets != nil {
			projectAccess.VariableSets = *access.ProjectVariableSets
		}
		attributes.ProjectAccess = projectAccess

		workspaceAccess := &TeamProjectWorkspaceAccess{
			SentinelMocks: "none",
			StateVersions: "none",
			Variables:     "none",
		}
		if access.WorkspaceRuns != nil {
			workspaceAccess.Runs = *access.WorkspaceRuns
		}
		if access.WorkspaceSentinelMocks != nil {
			workspaceAccess.SentinelMocks = *access.WorkspaceSentinelMocks
		}
		if access.WorkspaceStateVersions != nil {
			workspaceAccess.StateVersions = *access.WorkspaceStateVersions
		}
		if access.WorkspaceVariables != nil {
			workspaceAccess.Variables = *access.WorkspaceVariables
		}
		if access.WorkspaceCreate != nil {
			workspaceAccess.Create = *access.WorkspaceCreate
		}
		if access.WorkspaceLocking != nil {
			workspaceAccess.Locking = *access.WorkspaceLocking
		}
		if access.WorkspaceMove != nil {
			workspaceAccess.Move = *access.WorkspaceMove
		}
		if access.WorkspaceDelete != nil {
			workspaceAccess.Delete = *access.WorkspaceDelete
		}
		if access.WorkspaceRunTasks != nil {
			workspaceAccess.RunTasks = *access.WorkspaceRunTasks
		}
		attributes.WorkspaceAccess = workspaceAccess
	} else if access.Access != nil {
		// Fixed access level: use the access value
		attributes.Access = *access.Access
	}

	return jsonapi.Resource[TeamProjectAccessAttributes]{
		ID:         access.ID.String(),
		Type:       "team-projects", // TFE uses "team-projects" as the resource type
		Attributes: attributes,
		Relationships: TeamAndProjectRelationships{
			Team:    jsonapi.ToOne(access.TeamID.String(), "teams"),
			Project: jsonapi.ToOne(access.ProjectID.String(), "projects"),
		},
		Links: jsonapi.SelfLink{
			Self: "/api/v2/team-projects/" + access.ID.String(),
		},
	}
}

// List lists all team project accesses for a project
// GET /api/v2/projects/:id/relationships/team-access
// GET /api/v2/team-projects?filter[project][id]=:project_id
func (h *TeamProjectAccessHandlerV2) List(c *gin.Context) {
	projectID := c.Param("id")
	if projectID == "" {
		projectID = c.Query("filter[project][id]")
	}
	h.list(c, projectID, false)
}

func (h *TeamProjectAccessHandlerV2) ListEffective(c *gin.Context) {
	h.list(c, c.Param("id"), true)
}

func (h *TeamProjectAccessHandlerV2) list(c *gin.Context, projectIDStr string, effective bool) {
	if projectIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project ID is required")
		return
	}

	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID format")
		return
	}

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Verify project exists and user has access
	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Project not found")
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

	// Reading team access is gated on read access to the project, not team-management
	// permission - see teamAccessVisible in team_access_visibility.go for the TFE rule
	// this implements. Writes below remain admin-only.
	inOrg, err := h.rbacService.UserInOrg(c.Request.Context(), user.ID, org.ID)
	if err != nil || !inOrg {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You must be a member of this organization (via team membership)", "Project not found")
		return
	}

	// Callers who see every secret team see every access row; everyone else sees rows for
	// organization-visible teams plus secret teams they belong to. A caller who cannot manage
	// teams reads the list of a project they can read.
	if isTeamAdmin, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID); err != nil || !isTeamAdmin {
		canRead, err := h.rbacService.CheckResourcePermission(c.Request.Context(), user.ID,
			rbac.ResourceTypeProject, project.ID.String(), rbac.PermissionProjectRead, &project.ID)
		if err != nil || !canRead {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to read this project", "Project not found")
			return
		}
	}
	viewer, err := newTeamViewer(c.Request.Context(), h.rbacService, user.ID, org.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to resolve team memberships")
		return
	}

	if effective {
		writeEffectiveTeamAccess(c, h.teamRepo, viewer, org.ID, projectID, "")
		return
	}

	// Get all team project accesses for this project
	accesses, err := h.teamRepo.GetProjectAccess(projectID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve team project accesses")
		return
	}

	// Format responses, hiding rows the caller is not entitled to see
	data := make([]jsonapi.Resource[TeamProjectAccessAttributes], 0, len(accesses))
	for i := range accesses {
		if !viewer.sees(&accesses[i].Team) {
			continue
		}
		data = append(data, formatTeamProjectAccessResponse(&accesses[i]))
	}

	jsonapi.WriteDocumentMeta(c, http.StatusOK, data, jsonapi.NewFullPageMeta(len(data)))
}

// Create creates a new team project access
// POST /api/v2/projects/:id/relationships/team-access
// POST /api/v2/team-projects
func (h *TeamProjectAccessHandlerV2) Create(c *gin.Context) {
	// Support both project-scoped route and TFE-compatible route
	projectIDStr := c.Param("id")

	var req CreateTeamProjectAccessRequestV2
	if err := c.ShouldBindJSON(&req); err != nil {
		// Log the actual error for debugging
		logger.Debugf("TeamProjectAccess Create: JSON binding error: %v", err)
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", err.Error())
		return
	}

	// Debug: Log what we received
	logger.Debugf("TeamProjectAccess Create: Received request - Type: %s, Access: %v, ProjectAccess: %+v, WorkspaceAccess: %+v",
		req.Data.Type, req.Data.Attributes.Access, req.Data.Attributes.ProjectAccess, req.Data.Attributes.WorkspaceAccess)

	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	// Validate JSON:API format
	// TFE uses "team-projects" as the type
	if req.Data.Type != "team-projects" && req.Data.Type != "team-project-accesses" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'team-projects' or 'team-project-accesses'")
		return
	}

	// Get team ID from relationships
	teamIDStr := req.Data.Relationships.Team.Data.ID
	if teamIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Team ID is required in relationships.team.data.id")
		return
	}

	teamID, err := uuid.Parse(teamIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid team ID format")
		return
	}

	// Get project ID from relationships (TFE route) or URL param (legacy route)
	if projectIDStr == "" {
		// TFE route: project in relationships
		projectIDStr = req.Data.Relationships.Project.Data.ID
	}

	if projectIDStr == "" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Project ID is required (either in URL or relationships.project.data.id)")
		return
	}

	projectID, err := uuid.Parse(projectIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid project ID format")
		return
	}

	// Verify project exists
	project, err := h.projectRepo.GetByID(projectID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Project not found")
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

	// Check if user has permission to manage teams (team project access requires team management permission)
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "Only organization admins can manage team project access", "Project not found")
		return
	}
	// Managing teams decides who is on one; what a team may do to a project is its administrators' call.
	admin, err := h.rbacService.CheckProjectAdminPermission(c.Request.Context(), user.ID, project.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !admin {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "Only administrators of this project can change a team's access to it", "Project not found")
		return
	}

	// The team is looked at only now, after the caller's right to grant access on the project, so a
	// caller without it learns nothing about a team id. One of another organization is answered as
	// one that does not exist.
	// Granting a team access takes seeing the team (team_access_visibility.go).
	team, ok := visibleTeamByID(c, h.rbacService, h.teamRepo, user.ID, teamID)
	if !ok {
		return
	}
	if team.OrganizationID != project.OrganizationID {
		jsonapi.WriteError(c, http.StatusNotFound, jsonapi.TitleNotFound, "Team not found")
		return
	}

	accessEntry := &models.TeamProjectAccess{TeamID: teamID, ProjectID: projectID}
	if err := req.Data.Attributes.apply(accessEntry, true); err != nil {
		writeTeamGrantError(c, err)
		return
	}

	// Check if access already exists
	existingAccesses, _ := h.teamRepo.GetProjectAccess(projectID)
	for _, existing := range existingAccesses {
		if existing.TeamID == teamID {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Team already has access to this project")
			return
		}
	}

	// Create access entry
	if !mayGrantProjectAccess(c, h.rbacService, user.ID, accessEntry) {
		return
	}
	if err := h.teamRepo.WithContext(c.Request.Context()).CreateProjectAccess(accessEntry); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team not found")
			return
		}
		if repository.IsUniqueViolation(err) {
			jsonapi.WriteError(c, http.StatusConflict, "Conflict", "Team already has access to this project")
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not create team project access")
		return
	}

	jsonapi.WriteDocument(c, http.StatusCreated, formatTeamProjectAccessResponse(accessEntry))
}

// accessFromRoute loads the team project access a by-id request addresses. Two route shapes
// share the by-id handlers and name their parameters differently:
//
//	/api/v2/team-projects/:id                                    :id is the access (TFE)
//	/api/v2/projects/:id/relationships/team-access/:access_id    :id is the project
//
// GetByID, UpdateByID and DeleteByID all resolve the access here, so they cannot disagree about
// which parameter holds it. The org wall authorizes the project-scoped shape by :access_id
// (wallRegistry in middleware/org_wall_registry.go), so this must read the access from the same
// parameter: a handler that acts on a different one acts on a resource the wall never looked at.
//
// The project-scoped shape names a project, and an access of another project is not found under
// it; the TFE shape names none, so there is nothing to compare.
//
// When there is no access to return, the response has been written and ok is false.
func (h *TeamProjectAccessHandlerV2) accessFromRoute(c *gin.Context, userID uuid.UUID) (access *models.TeamProjectAccess, ok bool) {
	accessIDStr, projectIDStr := c.Param("id"), ""
	if scoped := c.Param("access_id"); scoped != "" {
		accessIDStr, projectIDStr = scoped, c.Param("id")
	}

	accessID, err := uuid.Parse(accessIDStr)
	if err != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "Invalid access ID format")
		return nil, false
	}

	access, err = h.teamRepo.GetProjectAccessByID(accessID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Team project access not found")
		return nil, false
	}

	if projectIDStr != "" {
		// A project id that does not parse names no project, so no access is under it either.
		projectID, err := uuid.Parse(projectIDStr)
		if err != nil || access.ProjectID != projectID {
			jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team project access not found")
			return nil, false
		}
	}
	if !accessRowVisible(c, h.rbacService, userID, &access.Team) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team project access not found")
		return nil, false
	}

	return access, true
}

// Get retrieves a team project access by ID
// GET /api/v2/team-projects/:id
// Alias for GetByID to match route expectations
func (h *TeamProjectAccessHandlerV2) Get(c *gin.Context) {
	h.GetByID(c)
}

// GetByID retrieves a team project access by ID
// GET /api/v2/projects/:id/relationships/team-access/:access_id
// GET /api/v2/team-projects/:id
func (h *TeamProjectAccessHandlerV2) GetByID(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Verify project exists and user has access
	project, err := h.projectRepo.GetByID(access.ProjectID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Project not found")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// The same rule as the listing: a caller who manages teams, or one who can read the project.
	// The team is one the caller sees (accessFromRoute).
	if isTeamAdmin, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID); err != nil || !isTeamAdmin {
		canRead, err := h.rbacService.CheckResourcePermission(c.Request.Context(), user.ID,
			rbac.ResourceTypeProject, access.ProjectID.String(), rbac.PermissionProjectRead, &access.ProjectID)
		if err != nil || !canRead {
			apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "You do not have permission to read this project", "Team project access not found")
			return
		}
	}

	jsonapi.WriteDocument(c, http.StatusOK, formatTeamProjectAccessResponse(access))
}

// Update updates team project access
// PATCH /api/v2/team-projects/:id
// Alias for UpdateByID to match route expectations
func (h *TeamProjectAccessHandlerV2) Update(c *gin.Context) {
	h.UpdateByID(c)
}

// UpdateByID updates team project access
// PATCH /api/v2/projects/:id/relationships/team-access/:access_id
// PATCH /api/v2/team-projects/:id
func (h *TeamProjectAccessHandlerV2) UpdateByID(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Verify project exists and user has access
	project, err := h.projectRepo.GetByID(access.ProjectID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Project not found")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	var req UpdateTeamProjectAccessRequestV2
	bindErr := c.ShouldBindJSON(&req)
	updated, err := h.teamRepo.WithContext(c.Request.Context()).EditProjectAccess(access,
		func(tx *gorm.DB, current *models.TeamProjectAccess) bool {
			permissions := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(tx),
				repository.NewTeamRepository(tx), repository.NewProjectRepository(tx))
			return applyTeamProjectAccessPatch(c, permissions, user.ID, org.ID, project, current, req, bindErr)
		})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		jsonapi.WriteError(c, http.StatusNotFound, "Not Found", "Team project access not found")
		return
	}
	if err != nil {
		if apierror.StateMutationConflict(c, err) {
			return
		}
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Could not update team project access")
		return
	}
	if updated != nil {
		jsonapi.WriteDocument(c, http.StatusOK, formatTeamProjectAccessResponse(updated))
	}
}

func applyTeamProjectAccessPatch(c *gin.Context, permissions *rbac.Service, userID, orgID uuid.UUID,
	project *models.Project, access *models.TeamProjectAccess, req UpdateTeamProjectAccessRequestV2, bindErr error,
) bool {
	// Check if user has permission to manage teams (team project access requires team management permission)
	hasPermission, err := permissions.CheckOrgManageTeams(c.Request.Context(), userID, orgID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, permissions, userID, project.OrganizationID, "Only organization admins can manage team project access", "Team project access not found")
		return false
	}
	// Managing teams decides who is on one; what a team may do to a project is its administrators' call.
	admin, err := permissions.CheckProjectAdminPermission(c.Request.Context(), userID, project.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !admin {
		apierror.RefuseInOrganization(c, permissions, userID, project.OrganizationID, "Only administrators of this project can change a team's access to it", "Team project access not found")
		return false
	}

	if bindErr != nil {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", bindErr.Error())
		return false
	}

	// Validate JSON:API format
	if req.Data.Type != "team-projects" && req.Data.Type != "team-project-accesses" {
		jsonapi.WriteError(c, http.StatusBadRequest, "Bad Request", "data.type must be 'team-projects' or 'team-project-accesses'")
		return false
	}
	if !jsonapi.ValidatePatchUUID(c, req.Data.ID, access.ID) {
		return false
	}

	if err := req.Data.Attributes.apply(access, false); err != nil {
		writeTeamGrantError(c, err)
		return false
	}

	return mayGrantProjectAccess(c, permissions, userID, access)
}

// Delete removes team project access
// DELETE /api/v2/team-projects/:id
// Alias for DeleteByID to match route expectations
func (h *TeamProjectAccessHandlerV2) Delete(c *gin.Context) {
	h.DeleteByID(c)
}

// DeleteByID removes team project access
// DELETE /api/v2/projects/:id/relationships/team-access/:access_id
// DELETE /api/v2/team-projects/:id
func (h *TeamProjectAccessHandlerV2) DeleteByID(c *gin.Context) {
	user, err := h.authService.GetUserFromContext(c)
	if err != nil {
		jsonapi.WriteError(c, http.StatusUnauthorized, "Unauthorized", "Authentication required")
		return
	}

	access, ok := h.accessFromRoute(c, user.ID)
	if !ok {
		return
	}

	// Verify project exists and user has access
	project, err := h.projectRepo.GetByID(access.ProjectID)
	if err != nil {
		jsonapi.WriteLookupError(c, err, "Project not found")
		return
	}

	org, err := h.orgRepo.GetByID(project.OrganizationID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to retrieve organization")
		return
	}

	// Check if user has permission to manage teams (team project access requires team management permission)
	hasPermission, err := h.rbacService.CheckOrgManageTeams(c.Request.Context(), user.ID, org.ID)
	if err != nil || !hasPermission {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "Only organization admins can manage team project access", "Team project access not found")
		return
	}
	// Managing teams decides who is on one; what a team may do to a project is its administrators' call.
	admin, err := h.rbacService.CheckProjectAdminPermission(c.Request.Context(), user.ID, project.ID)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return
	}
	if !admin {
		apierror.RefuseInOrganization(c, h.rbacService, user.ID, project.OrganizationID, "Only administrators of this project can change a team's access to it", "Team project access not found")
		return
	}

	if err := h.teamRepo.DeleteProjectAccess(access.ID); err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to delete team project access")
		return
	}

	c.Status(http.StatusNoContent)
}

// mayGrantProjectAccess holds a caller who is not a project admin to the access they have themselves (see
// rbac.Service.CheckProjectAccessGrant). It writes the JSON:API error and returns false on a refusal.
func mayGrantProjectAccess(c *gin.Context, permissions *rbac.Service, userID uuid.UUID, result *models.TeamProjectAccess) bool {
	allowed, err := permissions.CheckProjectAccessGrant(c.Request.Context(), userID, result)
	if err != nil {
		jsonapi.WriteError(c, http.StatusInternalServerError, "Internal Server Error", "Failed to check permissions")
		return false
	}
	if !allowed {
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", "You can give a team only the access you have on this project yourself")
		return false
	}
	return true
}
