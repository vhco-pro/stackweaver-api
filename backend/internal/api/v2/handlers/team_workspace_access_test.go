// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

func TestWorkspaceAccessKeepsStoredCustomPermissions(t *testing.T) {
	grant := models.TeamWorkspaceAccess{Access: new("custom"), Variables: new("read")}
	attrs := formatTeamWorkspaceAccessResponse(&grant).Attributes
	if attrs.Access != "custom" || attrs.Runs != "" || attrs.Variables != "read" {
		t.Errorf("stored custom grant read as %+v", attrs)
	}

	if err := (teamWorkspaceAccessInput{WorkspaceLocking: new(true)}).apply(&grant, false); err != nil {
		t.Fatal(err)
	}
	if grant.Runs != nil || grant.Variables == nil || *grant.Variables != "read" ||
		grant.WorkspaceLocking == nil || !*grant.WorkspaceLocking {
		t.Errorf("edit of stored custom grant produced %+v", grant)
	}
}
