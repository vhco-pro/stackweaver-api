// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// writeWorkspaceLoadError answers a failed load of a workspace that the caller's access was still to be
// checked on. Only a caller who is allowed to use the workspace is told that it could not be read, since
// that answer says that the workspace exists. allowed judges the workspace's own columns and its
// project's organization.
func writeWorkspaceLoadError(c *gin.Context, err error, workspaces *repository.WorkspaceRepository, rbacService *rbac.Service, id, missing string, allowed func(*models.Workspace) bool) {
	if !jsonapi.LookupNamesNoRecord(err) {
		if row, rowErr := workspaces.OwnRow().GetByID(id); rowErr != nil {
			err = rowErr
		} else {
			var orgErr error
			row.Project.ID = row.ProjectID
			row.Project.OrganizationID, orgErr = rbacService.OrgOfProject(c.Request.Context(), row.ProjectID)
			if orgErr == nil && !allowed(row) {
				err = gorm.ErrRecordNotFound
			}
		}
	}
	jsonapi.WriteLookupError(c, err, missing)
}
