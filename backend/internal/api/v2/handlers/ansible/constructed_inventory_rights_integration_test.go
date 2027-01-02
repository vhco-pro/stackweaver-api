// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A constructed inventory's rules, limit and variables decide what jobs do on the hosts of its inputs, so
// changing them takes what naming those inputs took.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestConstructedInventoryRights

//go:build integration

package ansible

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	ansiblesvc "github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
)

const constructedInputsRefusal = "Changing what this inventory builds requires read access to every input inventory and permission to run jobs in its project"

func TestConstructedInventoryRights(t *testing.T) {
	f := setupInventoryRights(t)
	const rules = "groups:\n  web: true\n"
	constructed := func(t *testing.T, inputs ...string) uuid.UUID {
		t.Helper()
		c := &models.AnsibleInventory{
			ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &f.p.ID, Name: "invright-" + uuid.NewString()[:8], Type: models.InventoryTypeConstructed,
			SourceVars: rules, ConstructedLimit: "web", Variables: models.InventoryVariables{"region": "east", "port": 22},
		}
		f.seed(t, c)
		for i, input := range inputs {
			f.seed(t, &models.AnsibleConstructedInput{ConstructedID: c.ID, InputID: uuid.MustParse(input), Position: i})
		}
		return c.ID
	}
	edit := func(t *testing.T, caller inventoryCaller, id uuid.UUID, attrs map[string]any) (int, []byte) {
		t.Helper()
		return f.as(t, caller, http.MethodPatch, "/ansible/inventories/"+id.String(), neighbourDocument(t, "ansible-inventories", attrs, nil, nil))
	}
	changes := map[string]map[string]any{
		"the rules":                     {"source-vars": "compose:\n  ansible_user: other\n"},
		"no rules":                      {"source-vars": ""},
		"the limit":                     {"constructed-limit": "all"},
		"no limit":                      {"constructed-limit": ""},
		"the variables":                 {"variables": map[string]any{"ansible_user": "other"}},
		"a number as a decimal":         {"variables": map[string]any{"port": json.RawMessage("22.0"), "region": "east"}},
		"no variables":                  {"variables": map[string]any{}},
		"the limit and the same inputs": {"constructed-limit": "all", "input-inventory-ids": []string{f.inventoryP, f.inventoryQ}},
	}
	same := map[string]map[string]any{
		"the name":          {"name": "set below"},
		"the description":   {"description": "other"},
		"the cache timeout": {"constructed-cache-timeout": 60},
		"everything as it is stored": {
			"description": "other", "source-vars": rules, "constructed-limit": "web", "variables": map[string]any{"port": 22, "region": "east"},
		},
		"the limit without the input": {"constructed-limit": "all", "input-inventory-ids": []string{f.inventoryP}},
	}
	for _, caller := range f.callers {
		t.Run(caller.name, func(t *testing.T) {
			for name, attrs := range changes {
				t.Run(name, func(t *testing.T) {
					id := constructed(t, f.inventoryP, f.inventoryQ)
					before := f.state(t, "ansible_inventories", id)
					code, body := edit(t, caller, id, attrs)
					want := caller.answer(http.StatusOK, http.StatusForbidden)
					assertStatus(t, name, code, body, want)
					if want == http.StatusOK {
						return
					}
					if f.state(t, "ansible_inventories", id) != before {
						t.Error("the refused edit was stored")
					}
					if !strings.Contains(string(body), constructedInputsRefusal) {
						t.Errorf("the refusal reads %s", body)
					}
				})
				t.Run(name+" on inputs of the same project", func(t *testing.T) {
					if _, names := attrs["input-inventory-ids"]; names {
						t.Skip("names the other project's input")
					}
					code, body := edit(t, caller, constructed(t, f.inventoryP), attrs)
					assertStatus(t, name, code, body, http.StatusOK)
				})
			}
			for name, attrs := range same {
				t.Run("only "+name, func(t *testing.T) {
					if name == "the name" {
						attrs = map[string]any{"name": "invright-" + uuid.NewString()[:8]}
					}
					code, body := edit(t, caller, constructed(t, f.inventoryP, f.inventoryQ), attrs)
					assertStatus(t, name, code, body, http.StatusOK)
				})
			}
		})
	}
	t.Run("without read of an input", func(t *testing.T) {
		for reads, want := range map[bool]int{false: http.StatusForbidden, true: http.StatusOK} {
			access := &models.TeamOrganizationAccess{ManageAnsibleJobs: true, ReadAnsibleInventories: reads}
			caller := inventoryCaller{token: f.teamKey(t, access, map[uuid.UUID]string{f.p.ID: "write"})}
			code, body := edit(t, caller, constructed(t, f.inventoryP, f.inventoryQ), map[string]any{"constructed-limit": "all"})
			assertStatus(t, fmt.Sprintf("the limit, with read %t", reads), code, body, want)
		}
	})

	// A build is used until the next one, so an edit of a host or group of it reaches the jobs until then.
	inventories := repository.NewAnsibleInventoryRepository(f.db)
	service := ansiblesvc.NewInventoryService(inventories, repository.NewOrganizationRepository(f.db))
	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(f.keys)
	rbacService := rbac.NewServiceWithTeams(repository.NewOrganizationRepository(f.db), repository.NewTeamRepository(f.db), repository.NewProjectRepository(f.db))
	hosts, groups := NewHostHandler(service, inventories, authService, rbacService), NewGroupHandler(service, inventories, authService, rbacService)
	routes := f.engine.Group("/api/v2", f.middleware...)
	routes.PATCH("/ansible/hosts/:id", hosts.Update)
	routes.DELETE("/ansible/hosts/:id", hosts.Delete)
	routes.DELETE("/ansible/hosts/:id/groups/:group_id", hosts.RemoveFromGroup)
	routes.PATCH("/ansible/groups/:id", groups.Update)
	routes.DELETE("/ansible/groups/:id", groups.Delete)
	marker := map[string]any{"variables": map[string]any{"invright_marker": "reached"}}
	built := []struct {
		name, method, kind string
		attrs              map[string]any
		member             bool
	}{
		{name: "a host's variables", method: http.MethodPatch, kind: "ansible-hosts", attrs: marker},
		{name: "a host's removal", method: http.MethodDelete, kind: "ansible-hosts"},
		{name: "a host's membership", method: http.MethodDelete, kind: "ansible-hosts", member: true},
		{name: "a group's variables", method: http.MethodPatch, kind: "ansible-groups", attrs: marker},
		{name: "a group's removal", method: http.MethodDelete, kind: "ansible-groups"},
	}
	for _, caller := range f.callers {
		for _, change := range built {
			for input, other := range map[string]bool{f.inventoryQ: true, f.inventoryP: false} {
				t.Run(caller.name+"/"+change.name+map[bool]string{true: "", false: " on inputs of the same project"}[other], func(t *testing.T) {
					id := constructed(t, input)
					host := models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: id, Name: "built", Enabled: true}
					group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: id, Name: "derived", Hosts: []models.AnsibleInventoryHost{host}}
					f.seed(t, group)
					before, err := ansiblesvc.RenderClaimInventory(f.db, id)
					if err != nil {
						t.Fatal(err)
					}
					path, body := "/ansible/hosts/"+host.ID.String(), ""
					if change.kind == "ansible-groups" {
						path = "/ansible/groups/" + group.ID.String()
					}
					if change.member {
						path += "/groups/" + group.ID.String()
					}
					want := http.StatusNoContent
					if change.attrs != nil {
						body, want = neighbourDocument(t, change.kind, change.attrs, nil, nil), http.StatusOK
					}
					if other {
						want = caller.answer(want, http.StatusForbidden)
					}
					code, answer := f.as(t, caller, change.method, path, body)
					assertStatus(t, change.name, code, answer, want)
					after, err := ansiblesvc.RenderClaimInventory(f.db, id)
					if err != nil {
						t.Fatal(err)
					}
					if refused := want == http.StatusForbidden; refused != (after == before) {
						t.Errorf("refused is %t, and the job's inventory went from %s to %s", refused, before, after)
					}
				})
			}
		}
	}
	// A write that waits for the inventory is decided on the inputs and the rights there are by then.
	t.Run("changed while it waits", func(t *testing.T) {
		for name, change := range map[string]struct {
			caller inventoryCaller
			inputs []string
			during func(tx *gorm.DB, id uuid.UUID, caller inventoryCaller) error
		}{
			"the inputs": {f.callers[1], []string{f.inventoryP}, func(tx *gorm.DB, id uuid.UUID, _ inventoryCaller) error {
				return tx.Create(&models.AnsibleConstructedInput{ConstructedID: id, InputID: uuid.MustParse(f.inventoryQ), Position: 1}).Error
			}},
			"the rights": {inventoryCaller{}, []string{f.inventoryP, f.inventoryQ}, func(tx *gorm.DB, _ uuid.UUID, caller inventoryCaller) error {
				return f.revoke(tx, caller)
			}},
		} {
			for _, write := range []string{"a host", "the limit"} {
				t.Run(name+" for "+write, func(t *testing.T) {
					caller := change.caller
					if name == "the rights" {
						caller.user = f.member(t, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "write"})
					}
					id := constructed(t, change.inputs...)
					host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: id, Name: "built", Enabled: true}
					f.seed(t, host)
					code, body := f.during(t,
						func(tx *gorm.DB) error {
							return tx.Exec("SELECT pg_advisory_xact_lock(?)", repository.InventorySyncLockKey(id)).Error
						},
						func(tx *gorm.DB) error { return change.during(tx, id, caller) },
						func() (int, []byte) {
							if write == "a host" {
								return f.as(t, caller, http.MethodPatch, "/ansible/hosts/"+host.ID.String(), neighbourDocument(t, "ansible-hosts", marker, nil, nil))
							}
							return edit(t, caller, id, map[string]any{"constructed-limit": "all"})
						})
					assertStatus(t, write, code, body, http.StatusForbidden)
				})
			}
		}
	})
	t.Run("they reach the job", func(t *testing.T) {
		id := constructed(t, f.inventoryP, f.inventoryQ)
		code, body := edit(t, f.callers[0], id, map[string]any{
			"source-vars": "compose:\n  ansible_user: other\n", "constructed-limit": "all", "variables": map[string]any{"invright_marker": "reached"},
		})
		assertStatus(t, "the edit", code, body, http.StatusOK)
		rendered, err := ansiblesvc.RenderClaimInventory(f.db, id)
		if err != nil || !strings.Contains(rendered, "invright_marker") {
			t.Errorf("the job's inventory is %s, error %v; want the variable in it", rendered, err)
		}
		stored, err := inventories.GetByID(id)
		if err != nil {
			t.Fatal(err)
		}
		build, err := ansiblesvc.ConstructedCommand(t.Context(), inventories, service, stored)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(build.Files["constructed.yml"], "ansible_user") || !strings.Contains(strings.Join(build.Args, " "), "--limit=all") {
			t.Errorf("the build does not have the rules and the limit: %v, %s", build.Args, build.Files["constructed.yml"])
		}
	})
}
