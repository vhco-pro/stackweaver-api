// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The env variables of a project's own variable set reach the jobs of its job templates, so changing them
// takes what naming the inventories of those templates took.
//
//	go test -tags integration ./internal/api/v2/handlers/ansible/ -run TestVariableSetInventoryRights

//go:build integration

package ansible

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
	"gorm.io/gorm"
)

const variableSetInventoriesRefusal = "Changing what this variable set gives to Ansible jobs requires permission to run jobs in the project of every inventory the project's job templates use"

func TestVariableSetInventoryRights(t *testing.T) {
	f := setupInventoryRights(t)
	sets, values := repository.NewVariableSetRepository(f.db), repository.NewVariableSetVariableRepository(f.db)
	orgs, projects, templates := repository.NewOrganizationRepository(f.db), repository.NewProjectRepository(f.db), repository.NewAnsibleJobTemplateRepository(f.db)
	authService := auth.NewService(repository.NewUserRepository(f.db))
	authService.SetAPIKeyService(f.keys)
	service := variable.NewServiceWithTemplateVariables(nil, sets, nil, repository.NewAnsibleJobTemplateVariableRepository(f.db), bytes.Repeat([]byte{7}, 32))
	h := handlers.NewVariableSetHandlerV2(sets, values, orgs, projects, repository.NewWorkspaceRepository(f.db), templates, authService,
		rbac.NewServiceWithTeams(orgs, repository.NewTeamRepository(f.db), projects), service)
	routes := f.engine.Group("/api/v2", f.middleware...)
	routes.POST("/organizations/:name/varsets", h.CreateVariableSet)
	routes.PATCH("/varsets/:id", h.UpdateVariableSet)
	routes.DELETE("/varsets/:id", h.DeleteVariableSet)
	routes.POST("/varsets/:id/relationships/projects", h.AssignProject)
	routes.DELETE("/varsets/:id/relationships/projects", h.UnassignProject)
	routes.POST("/varsets/:id/relationships/vars", h.CreateVariableSetVariable)
	routes.PATCH("/varsets/:id/relationships/vars/:variable_id", h.UpdateVariableSetVariable)
	routes.DELETE("/varsets/:id/relationships/vars/:variable_id", h.DeleteVariableSetVariable)
	t.Cleanup(func() {
		for _, table := range []string{"variable_set_variables", "variable_set_projects", "variable_set_workspaces"} {
			if err := f.db.Exec("DELETE FROM "+table+" WHERE variable_set_id IN (SELECT id FROM variable_sets WHERE organization_id = ?)", f.org.ID).Error; err != nil {
				t.Errorf("clearing %s: %v", table, err)
			}
		}
		if err := f.db.Exec("DELETE FROM variable_sets WHERE organization_id = ?", f.org.ID).Error; err != nil {
			t.Errorf("removing the sets: %v", err)
		}
	})

	// set stores one of P with an env and an OpenTofu variable.
	type stored struct{ set, env, tofu string }
	set := func(t *testing.T, attached bool) stored {
		t.Helper()
		s := stored{"varset-" + uuid.NewString()[:16], "var-" + uuid.NewString()[:16], "var-" + uuid.NewString()[:16]}
		f.seed(t, &models.VariableSet{ID: s.set, OrganizationID: f.org.ID, ProjectID: &f.p.ID, Scope: "project", Name: "invright-" + uuid.NewString()[:8], CreatedBy: f.owner.ID},
			&models.VariableSetVariable{ID: s.env, VariableSetID: s.set, Key: "release", Value: "1", Category: "env"},
			&models.VariableSetVariable{ID: s.tofu, VariableSetID: s.set, Key: "region", Value: "eu", Category: "terraform"})
		if attached {
			f.seed(t, &models.VariableSetProject{VariableSetID: s.set, ProjectID: f.p.ID})
		}
		return s
	}
	state := func(t *testing.T, s stored) (all string) {
		t.Helper()
		err := f.db.Raw(`SELECT concat((SELECT s::text FROM variable_sets s WHERE id = @id),
			(SELECT string_agg(v::text, ',' ORDER BY id) FROM variable_set_variables v WHERE variable_set_id = @id),
			(SELECT string_agg(p::text, ',') FROM variable_set_projects p WHERE variable_set_id = @id),
			(SELECT string_agg(o.id, ',' ORDER BY o.id) FROM variable_sets o WHERE o.organization_id = @org))`, map[string]any{"id": s.set, "org": f.org.ID}).Scan(&all).Error
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	vars := func(attrs string) string { return `{"data":{"type":"vars","attributes":{` + attrs + `}}}` }
	named := func(attrs string) string { return `{"data":{"type":"varsets","attributes":{` + attrs + `}}}` }
	project := `{"data":[{"type":"projects","id":"` + f.p.ID.String() + `"}]}`
	type request struct {
		method, path, body string
		allowed            int
		unattached         bool // the set applies to nothing yet
	}
	create := func(attrs, attached string) func(stored) request {
		return func(stored) request {
			return request{
				method: http.MethodPost, path: "/organizations/" + f.org.Name + "/varsets", allowed: http.StatusCreated,
				body: `{"data":{"type":"varsets","attributes":{"name":"invright-` + uuid.NewString()[:8] + `"},"relationships":{"parent":{"data":{"type":"projects","id":"` + f.p.ID.String() + `"}},
					"vars":{"data":[{"type":"vars","attributes":{` + attrs + `}}]}` + attached + `}}}`,
			}
		}
	}
	attached := `,"projects":` + project
	reaching := map[string]func(stored) request{
		"a new variable": func(s stored) request {
			return request{http.MethodPost, "/varsets/" + s.set + "/relationships/vars", vars(`"key":"stage","value":"two","category":"env"`), http.StatusCreated, false}
		},
		"another value": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set + "/relationships/vars/" + s.env, vars(`"value":"2"`), http.StatusOK, false}
		},
		"another name": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set + "/relationships/vars/" + s.env, vars(`"key":"version"`), http.StatusOK, false}
		},
		"an OpenTofu variable made an env one": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set + "/relationships/vars/" + s.tofu, vars(`"category":"env"`), http.StatusOK, false}
		},
		"a variable removed": func(s stored) request {
			return request{http.MethodDelete, "/varsets/" + s.set + "/relationships/vars/" + s.env, "", http.StatusNoContent, false}
		},
		"the set made one that overrides": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set, named(`"priority":true`), http.StatusOK, false}
		},
		"the set removed": func(s stored) request {
			return request{http.MethodDelete, "/varsets/" + s.set, "", http.StatusNoContent, false}
		},
		"the set applied": func(s stored) request {
			return request{http.MethodPost, "/varsets/" + s.set + "/relationships/projects", project, http.StatusNoContent, true}
		},
		"the set applied by its document": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set, `{"data":{"type":"varsets","attributes":{},"relationships":{"projects":` + project + `}}}`, http.StatusOK, true}
		},
		"the set taken off": func(s stored) request {
			return request{http.MethodDelete, "/varsets/" + s.set + "/relationships/projects", project, http.StatusNoContent, false}
		},
		"a new set": create(`"key":"stage","value":"two","category":"env"`, attached),
	}
	others := map[string]func(stored) request{
		"a description of the set": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set, named(`"description":"nightly"`), http.StatusOK, false}
		},
		"the stored value and a description": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set + "/relationships/vars/" + s.env, vars(`"key":"release","value":"1","category":"env","description":"nightly"`), http.StatusOK, false}
		},
		"an OpenTofu variable": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set + "/relationships/vars/" + s.tofu, vars(`"value":"us"`), http.StatusOK, false}
		},
		"a new OpenTofu variable": func(s stored) request {
			return request{http.MethodPost, "/varsets/" + s.set + "/relationships/vars", vars(`"key":"zone","value":"b","category":"terraform"`), http.StatusCreated, false}
		},
		"a variable of a set that applies to nothing": func(s stored) request {
			return request{http.MethodPatch, "/varsets/" + s.set + "/relationships/vars/" + s.env, vars(`"value":"2"`), http.StatusOK, true}
		},
		"the set applied again": func(s stored) request {
			return request{http.MethodPost, "/varsets/" + s.set + "/relationships/projects", project, http.StatusNoContent, false}
		},
		"a new set that applies to nothing": create(`"key":"stage","value":"two","category":"env"`, ""),
		"a new set of OpenTofu variables":   create(`"key":"zone","value":"b","category":"terraform"`, attached),
	}

	// No template of P is on another project's inventory yet.
	f.template(t, f.inventoryP)
	t.Run("its own project's inventories", func(t *testing.T) {
		for _, caller := range f.callers {
			t.Run(caller.name, func(t *testing.T) {
				for what, of := range reaching {
					r := of(set(t, true))
					if r.unattached {
						r = of(set(t, false))
					}
					code, body := f.as(t, caller, r.method, r.path, r.body)
					assertStatus(t, what, code, body, r.allowed)
				}
			})
		}
	})

	for kind, inventory := range f.inventories() {
		t.Run(kind, func(t *testing.T) {
			template := f.template(t, inventory)
			defer func() {
				if err := f.db.Model(template).UpdateColumn("inventory_id", f.inventoryP).Error; err != nil {
					t.Fatal(err)
				}
			}()
			for _, caller := range f.callers {
				t.Run(caller.name, func(t *testing.T) {
					for what, of := range reaching {
						s := set(t, true)
						if of(s).unattached {
							s = set(t, false)
						}
						r, before := of(s), state(t, s)
						code, body := f.as(t, caller, r.method, r.path, r.body)
						if caller.runs {
							assertStatus(t, what, code, body, r.allowed)
							continue
						}
						if code != http.StatusForbidden {
							t.Errorf("%s = %d, want 403 (%.200s)", what, code, body)
							continue
						}
						if got := detail(t, body); got != variableSetInventoriesRefusal {
							t.Errorf("%s: detail %q", what, got)
						}
						if state(t, s) != before {
							t.Errorf("%s: the refused request changed what is stored", what)
						}
					}
					for what, of := range others {
						s := set(t, true)
						if of(s).unattached {
							s = set(t, false)
						}
						r := of(s)
						code, body := f.as(t, caller, r.method, r.path, r.body)
						assertStatus(t, what, code, body, r.allowed)
					}
				})
			}
			// What the rule is about: the job of the template gets the value.
			s := set(t, true)
			code, body := f.as(t, f.callers[0], http.MethodPost, "/varsets/"+s.set+"/relationships/vars", vars(`"key":"reaches","value":"yes","category":"env"`))
			assertStatus(t, "a new variable", code, body, http.StatusCreated)
			got, _, err := service.GetVariablesForAnsibleJob(t.Context(), f.p.ID, &template.ID, nil, nil, nil)
			if err != nil || got["reaches"] != "yes" {
				t.Errorf("a job of the template gets %v, %v", got["reaches"], err)
			}
		})
	}

	// A write that waits is decided on the templates and the rights there are by then.
	t.Run("the rights changed while it waits", func(t *testing.T) {
		f.template(t, f.inventoryQ)
		caller := inventoryCaller{user: f.member(t, map[uuid.UUID]string{f.p.ID: "write", f.q.ID: "write"})}
		s := set(t, true)
		r := reaching["another value"](s)
		code, body := f.during(t,
			func(tx *gorm.DB) error {
				return tx.Exec("SELECT 1 FROM variable_sets WHERE id = ? FOR UPDATE", s.set).Error
			},
			func(tx *gorm.DB) error { return f.revoke(tx, caller) },
			func() (int, []byte) { return f.as(t, caller, r.method, r.path, r.body) })
		assertStatus(t, "another value", code, body, http.StatusForbidden)
	})
	t.Run("a template changed while a new set waits", func(t *testing.T) {
		if err := f.db.Exec("UPDATE ansible_job_templates SET inventory_id = ? WHERE project_id = ?", f.inventoryP, f.p.ID).Error; err != nil {
			t.Fatal(err)
		}
		template, s := f.template(t, f.inventoryP), set(t, false)
		r, before := reaching["a new set"](s), state(t, s)
		code, body := f.during(t,
			func(tx *gorm.DB) error {
				return tx.Exec("SELECT 1 FROM projects WHERE id = ? FOR UPDATE", f.p.ID).Error
			},
			func(tx *gorm.DB) error {
				return tx.Exec("UPDATE ansible_job_templates SET inventory_id = ? WHERE id = ?", f.inventoryQ, template.ID).Error
			},
			func() (int, []byte) { return f.as(t, f.callers[1], r.method, r.path, r.body) })
		assertStatus(t, "a new set", code, body, http.StatusForbidden)
		if state(t, s) != before {
			t.Error("the refused set was stored")
		}
	})
}
