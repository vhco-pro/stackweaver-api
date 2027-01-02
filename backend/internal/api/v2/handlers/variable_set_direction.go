// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

// errVarsetDirects refuses a write that changes where the credentials of Ansible jobs are sent.
var errVarsetDirects = errors.New("the variable set directs the credentials of Ansible jobs")

// A variable set's env variables reach the Ansible jobs of the projects the set applies to: those
// launched from a job template, launched directly and relaunched. One that Ansible connects by or
// evaluates (ansible.CheckStoredVariable) decides where the credentials of those jobs are sent, so
// adding, changing or removing it, and changing where such a set applies, its name or whether it
// overrides, takes what directing a job template's credentials takes: credential read in each of
// those projects where a job template holds credentials or a job ran with some. A set that reaches
// no such project is edited as before, and so is every OpenTofu use of it.
//
// The decision is taken, and the permissions for it are read, in the write's transaction under the
// set's row lock (VariableSetRepository.Locked). So two writes on one set, one that adds the variable
// and one that attaches the project, cannot each pass on a state the other is about to change, and a
// write that waited for the lock does not pass on a permission that was taken away meanwhile.
//
// A project's own set is also part of what the project's job templates run: a write that changes what
// its env variables give their jobs takes what changing such a template takes, job execute in the project
// of each inventory they use, when that is another one. A set of the organization is not held to this.
// An OpenTofu variable reaches no such job.

// errVarsetInventories refuses a write that changes what jobs on another project's inventory get.
var errVarsetInventories = errors.New("the variable set reaches jobs on the inventories of other projects")

// varsetGuard decides what the caller may change about a variable set.
type varsetGuard struct {
	ctx    context.Context //nolint:containedctx // of the one request the guard is made for
	rbac   *rbac.Service
	userID uuid.UUID
}

// varsetChange is what a write changes: where credentials are sent, and what any Ansible job gets.
type varsetChange struct {
	directs, reaches bool
}

func (h *VariableSetHandlerV2) guardVarset(c *gin.Context, userID uuid.UUID) varsetGuard {
	return varsetGuard{ctx: c.Request.Context(), rbac: h.rbacService, userID: userID}
}

// holds decides, in the transaction that makes the change and under the set's lock: errVarsetDirects
// when the change directs and the set, as it will be with global and also, reaches a project the caller
// may not direct, and errVarsetInventories when it reaches jobs on an inventory of a project the caller
// may not run jobs in.
func (g varsetGuard) holds(tx *gorm.DB, set *models.VariableSet, global bool, also []uuid.UUID, change varsetChange) error {
	if change.directs {
		projects, err := repository.CredentialedProjects(tx, set, global, also)
		if err != nil {
			return err
		}
		if err := g.mayIn(tx, projects, rbac.ResourceTypeAnsibleCredential, rbac.PermissionAnsibleCredentialRead, errVarsetDirects); err != nil {
			return err
		}
	}
	if !change.reaches {
		return nil
	}
	projects, err := repository.VariableSetInventoryProjects(tx, set, also, true)
	if err != nil {
		return err
	}
	return g.mayIn(tx, projects, rbac.ResourceTypeAnsibleJob, rbac.PermissionAnsibleJobExecute, errVarsetInventories)
}

// mayIn answers refusal unless the caller has the permission in each of the projects.
func (g varsetGuard) mayIn(tx *gorm.DB, projects []uuid.UUID, resource rbac.ResourceType, permission rbac.Permission, refusal error) error {
	service := g.rbac.On(tx)
	for i := range projects {
		allowed, err := service.CheckAnsibleResourcePermission(g.ctx, g.userID, resource, "", permission, &projects[i])
		if errors.Is(err, gorm.ErrRecordNotFound) {
			allowed, err = false, nil // the project is being deleted
		}
		if err != nil {
			return fmt.Errorf("checking %s in project %s: %w", permission, projects[i], err)
		}
		if !allowed {
			return refusal
		}
	}
	return nil
}

// varsetRefused answers a write that holds refused, and reports whether it did. change is what the write
// does to a variable that directs credentials.
func varsetRefused(c *gin.Context, err error, change string) bool {
	switch {
	case errors.Is(err, errVarsetDirects):
		refuseVarsetDirection(c, change)
	case errors.Is(err, errVarsetInventories):
		jsonapi.WriteError(c, http.StatusForbidden, "Forbidden",
			"Changing what this variable set gives to Ansible jobs requires permission to run jobs in the project of every inventory the project's job templates use")
	default:
		return false
	}
	return true
}

func refuseVarsetDirection(c *gin.Context, change string) {
	jsonapi.WriteError(c, http.StatusForbidden, "Forbidden", fmt.Sprintf(
		"%s: the variable set reaches Ansible jobs that hold credentials, and this needs permission to use credentials in their projects", change))
}

// readableVarsetValue is the stored value in plain text; ok is false for one that is not shown, a
// sensitive or an encrypted one. Such a value is never read to decide an answer, so no answer says
// anything about it: it counts as one that directs wherever a job would receive it.
func (h *VariableSetHandlerV2) readableVarsetValue(v *models.VariableSetVariable) (value string, ok bool) {
	if v.Encrypted || v.Sensitive {
		return "", false
	}
	return v.Value, true
}

// varsetProjectsChange reports, under the set's lock, whether attaching add and detaching remove
// changes the projects the set is attached to. replace, when not nil, is the whole list the set is
// to have instead. A request that leaves the list as it is changes nothing about where the set
// applies, so it takes no more than editing the set.
func varsetProjectsChange(tx *gorm.DB, setID string, add, remove []uuid.UUID, replace *[]uuid.UUID) (bool, error) {
	var attached []uuid.UUID
	if err := tx.Model(&models.VariableSetProject{}).Where("variable_set_id = ?", setID).Pluck("project_id", &attached).Error; err != nil {
		return false, fmt.Errorf("reading the projects of variable set %s: %w", setID, err)
	}
	has := make(map[uuid.UUID]bool, len(attached))
	for _, id := range attached {
		has[id] = true
	}
	if replace != nil {
		want := make(map[uuid.UUID]bool, len(*replace))
		for _, id := range *replace {
			want[id] = true
		}
		if len(want) != len(has) {
			return true, nil
		}
		for id := range want {
			if !has[id] {
				return true, nil
			}
		}
		return false, nil
	}
	for _, id := range add {
		if !has[id] {
			return true, nil
		}
	}
	for _, id := range remove {
		if has[id] {
			return true, nil
		}
	}
	return false, nil
}

// varsetVariableDirects reports whether a stored variable directs credentials. One whose value
// cannot be read counts as one that does.
func (h *VariableSetHandlerV2) varsetVariableDirects(v *models.VariableSetVariable) bool {
	if !reachesAnsible(v.Category) {
		return false // an OpenTofu variable reaches no Ansible job, readable or not
	}
	value, ok := h.readableVarsetValue(v)
	return !ok || ansible.CheckStoredVariable(v.Category, v.Key, value) != nil
}

// reachesAnsible reports whether an Ansible job gets variables of the category.
func reachesAnsible(category string) bool { return category == "" || category == "env" }

// varsetHolds is what a change of the whole set, read through tx, changes: whether it holds a variable
// that directs credentials, and one that Ansible jobs get.
func (h *VariableSetHandlerV2) varsetHolds(tx *gorm.DB, setID string) (varsetChange, error) {
	var change varsetChange
	var variables []models.VariableSetVariable
	if err := tx.Where("variable_set_id = ?", setID).Find(&variables).Error; err != nil {
		return change, fmt.Errorf("reading the variables of variable set %s: %w", setID, err)
	}
	for i := range variables {
		change.reaches = change.reaches || reachesAnsible(variables[i].Category)
		change.directs = change.directs || h.varsetVariableDirects(&variables[i])
	}
	return change, nil
}

// varsetVariableChanges reports what giving the stored variable a new key, value or category, each nil
// for none, changes: where credentials are sent, when the variable directs them before or after and is
// not the same after as before, and what Ansible jobs get, when they get it before or after. A value sent
// for a variable whose value is not shown, an encrypted or a sensitive one, is always a change, so the
// answer never says whether a guess matched.
func (h *VariableSetHandlerV2) varsetVariableChanges(stored *models.VariableSetVariable, key, value, category *string) varsetChange {
	before, readable := h.readableVarsetValue(stored)
	afterKey, afterValue, afterCategory := stored.Key, before, stored.Category
	if key != nil {
		afterKey = *key
	}
	if category != nil {
		afterCategory = *category
	}
	sameValue := value == nil || readable && !stored.Encrypted && !stored.Sensitive && *value == before
	if value != nil {
		afterValue = *value
	}
	if afterKey == stored.Key && afterCategory == stored.Category && sameValue {
		return varsetChange{}
	}
	change := varsetChange{reaches: reachesAnsible(stored.Category) || reachesAnsible(afterCategory)}
	// A value that cannot be read and is not replaced counts as one that directs wherever a job
	// would receive it, so giving it the env category is such a change.
	change.directs = !readable && value == nil && reachesAnsible(afterCategory) ||
		h.varsetVariableDirects(stored) || ansible.CheckStoredVariable(afterCategory, afterKey, afterValue) != nil
	return change
}
