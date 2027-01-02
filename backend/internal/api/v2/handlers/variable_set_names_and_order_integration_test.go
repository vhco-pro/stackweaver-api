// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// A variable set keeps a name that its column holds, and the lists keep their order when one of their
// rows is edited.
//
//	go test -tags integration -count=1 ./internal/api/v2/handlers/ -run 'TestVariableSet(Names|Lists)'

//go:build integration

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/rbac"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/variable"
)

// varsetCaller sends requests to the variable set routes as the organization's owner.
func varsetCaller(t *testing.T, f *varsetAuthzFixture) (call func(method, path, body string) (int, string), orgName string) {
	t.Helper()
	db := f.db
	orgRepo, projectRepo := repository.NewOrganizationRepository(db), repository.NewProjectRepository(db)
	vars := variable.NewServiceWithVariableSetsAndWorkspace(nil, nil, nil, []byte("0123456789abcdef0123456789abcdef"))
	h := NewVariableSetHandlerV2(repository.NewVariableSetRepository(db), repository.NewVariableSetVariableRepository(db), orgRepo, projectRepo,
		repository.NewWorkspaceRepository(db), nil, auth.NewService(repository.NewUserRepository(db)),
		rbac.NewServiceWithTeams(orgRepo, repository.NewTeamRepository(db), projectRepo), vars)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", f.owner.ID) })
	router.GET("/organizations/:name/varsets", h.ListVariableSets)
	router.POST("/organizations/:name/varsets", h.CreateVariableSet)
	router.GET("/varsets/:id", h.GetVariableSet)
	router.PATCH("/varsets/:id", h.UpdateVariableSet)
	router.GET("/varsets/:id/relationships/vars", h.ListVariableSetVariables)
	var set models.VariableSet
	if err := db.Preload("Organization").First(&set, "id = ?", f.orgVarset).Error; err != nil {
		t.Fatal(err)
	}
	return func(method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body)))
		return rec.Code, rec.Body.String()
	}, set.Organization.Name
}

func TestVariableSetNames(t *testing.T) {
	f := setupVarsetAuthz(t)
	call, org := varsetCaller(t, f)
	for name, value := range map[string]string{"empty": "", "blank": "  ", "too long": strings.Repeat("é", 256)} {
		t.Run(name, func(t *testing.T) {
			body := `{"data":{"type":"varsets","attributes":{"name":"` + value + `"}}}`
			for method, path := range map[string]string{http.MethodPost: "/organizations/" + org + "/varsets", http.MethodPatch: "/varsets/" + f.orgVarset} {
				if code, answer := call(method, path, body); code < 400 || code >= 500 {
					t.Errorf("%s: %d %s, want the name refused", method, code, answer)
				}
			}
		})
	}
	if code, answer := call(http.MethodPatch, "/varsets/"+f.orgVarset, `{"data":{"type":"varsets","attributes":{"name":"`+strings.Repeat("é", 255)+`"}}}`); code != http.StatusOK {
		t.Errorf("a name of 255 characters: %d %s", code, answer)
	}
}

func TestVariableSetListsKeepTheirOrder(t *testing.T) {
	f := setupVarsetAuthz(t)
	call, org := varsetCaller(t, f)
	var set models.VariableSet
	if err := f.db.First(&set, "id = ?", f.orgVarset).Error; err != nil {
		t.Fatal(err)
	}
	sfx := uuid.NewString()[:8]
	var first models.VariableSet
	for i, name := range []string{"b", "c", "a"} {
		vs := models.VariableSet{OrganizationID: set.OrganizationID, Name: name + sfx, CreatedBy: f.owner.ID}
		if err := f.db.Create(&vs).Error; err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.db.Delete(&models.VariableSet{}, "id = ?", vs.ID) })
		v := models.VariableSetVariable{VariableSetID: f.orgVarset, Key: name + sfx, Category: "env"}
		if err := f.db.Create(&v).Error; err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			first = vs
		}
	}
	// PostgreSQL returns an edited row after the others unless it is told an order.
	if err := f.db.Model(&first).Update("description", "edited").Error; err != nil {
		t.Fatal(err)
	}
	if err := f.db.Model(&models.VariableSetVariable{}).Where("variable_set_id = ? AND key = ?", f.orgVarset, "a"+sfx).Update("value", "edited").Error; err != nil {
		t.Fatal(err)
	}

	type resource struct {
		Attributes    struct{ Name, Key string }
		Relationships struct {
			Vars struct {
				Data []struct{ Attributes struct{ Key string } }
			}
		}
	}
	ours := func(names []string) []string {
		return slices.DeleteFunc(names, func(name string) bool { return !strings.HasSuffix(name, sfx) })
	}
	want := []string{"a" + sfx, "b" + sfx, "c" + sfx}
	for path, read := range map[string]func(body string) []string{
		"/organizations/" + org + "/varsets": func(body string) []string {
			var doc struct{ Data []resource }
			_ = json.Unmarshal([]byte(body), &doc)
			var names []string
			for _, r := range doc.Data {
				names = append(names, r.Attributes.Name)
			}
			return names
		},
		"/varsets/" + f.orgVarset + "/relationships/vars": func(body string) []string {
			var doc struct{ Data []resource }
			_ = json.Unmarshal([]byte(body), &doc)
			var names []string
			for _, r := range doc.Data {
				names = append(names, r.Attributes.Key)
			}
			return names
		},
		"/varsets/" + f.orgVarset: func(body string) []string {
			var doc struct{ Data resource }
			_ = json.Unmarshal([]byte(body), &doc)
			var names []string
			for _, v := range doc.Data.Relationships.Vars.Data {
				names = append(names, v.Attributes.Key)
			}
			return names
		},
	} {
		code, body := call(http.MethodGet, path, "")
		if got := ours(read(body)); code != http.StatusOK || !slices.Equal(got, want) {
			t.Errorf("%s: %d %v, want %v", path, code, got, want)
		}
	}
}
