// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package api_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/ansible"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/registry"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var errLookupConnection = errors.New("dial tcp database.invalid: connection refused")

type unavailableLookupConnector struct{}

func (unavailableLookupConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, errLookupConnection
}

func (unavailableLookupConnector) Driver() driver.Driver { return nil }

func TestHandlersReturn503WhenTheFirstLookupFails(t *testing.T) {
	gin.SetMode(gin.TestMode)
	conn := sql.OpenDB(unavailableLookupConnector{})
	db, err := dbtest.OpenDialector(t, postgres.New(postgres.Config{Conn: conn}), &gorm.Config{
		DisableAutomaticPing: true,
		Logger:               logger.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	orgs := repository.NewOrganizationRepository(db)
	workspaces := terraform.NewWorkspaceHandlerV2(repository.NewWorkspaceRepository(db), nil, orgs, nil, nil, nil, nil, nil, nil, nil, nil, db)
	schedules := ansible.NewScheduleHandler(nil, orgs, nil, nil)
	projects := handlers.NewProjectHandlerV2(nil, orgs, nil, nil, nil, nil, nil, nil)
	modules := handlers.NewRegistryModuleHandler(registry.NewModuleService(nil, nil, nil, orgs, nil), auth.NewService(nil), orgs, nil)
	router := gin.New()
	router.GET("/organizations/:name/workspaces/:workspace_name", workspaces.GetByOrganizationAndName)
	router.POST("/organizations/:name/workspaces", workspaces.Create)
	router.GET("/organizations/:name/ansible/schedules", schedules.ListByOrganization)
	router.POST("/organizations/:name/ansible/schedules", schedules.Create)
	router.GET("/organizations/:name/projects", projects.List)
	router.POST("/organizations/:name/projects", projects.Create)
	router.GET("/v1/modules/:namespace/:name/:provider/versions", modules.GetModuleVersions)
	for _, test := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/organizations/demo/workspaces/example", ""},
		{http.MethodPost, "/organizations/demo/workspaces", ""},
		{http.MethodGet, "/organizations/demo/ansible/schedules", ""},
		{http.MethodPost, "/organizations/demo/ansible/schedules", `{"data":{"type":"schedules","attributes":{"name":"daily","schedule-type":"job_template","cron-expression":"0 0 * * *","timezone":"UTC"}}}`},
		{http.MethodGet, "/organizations/demo/projects", ""},
		{http.MethodPost, "/organizations/demo/projects", ""},
		{http.MethodGet, "/v1/modules/demo/example/aws/versions", ""},
	} {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), test.method, test.path, strings.NewReader(test.body))
			res := httptest.NewRecorder()
			router.ServeHTTP(res, req)
			if res.Code != http.StatusServiceUnavailable || strings.Contains(res.Body.String(), "database.invalid") {
				t.Errorf("HTTP %d %s, want 503 without the connection error", res.Code, res.Body)
			}
		})
	}
}
