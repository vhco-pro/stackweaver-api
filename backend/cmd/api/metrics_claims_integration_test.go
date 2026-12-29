// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestClaimsReachTheMetricsOfTheProcess: the server main builds counts a launcher's report in the
// metrics it serves. The report is the shortest one that ends a claim: a launcher stopped a job that
// was deleted meanwhile, and only the job's execution is left.
func TestClaimsReachTheMetricsOfTheProcess(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("STORAGE_BACKEND", "disabled")
	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	tag := uuid.NewString()
	now := time.Now()
	org := &models.Organization{ID: uuid.New(), Name: "claims-" + tag, Email: tag + "@example.invalid"}
	user := &models.User{ID: uuid.New(), ZitadelSubject: "claims-" + tag, Email: "user-" + tag + "@example.invalid"}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "claims-" + tag, Kind: models.AgentPoolKindCustomer}
	runner := &models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "claims-" + tag, Kind: models.AgentPoolKindCustomer, Status: models.RunnerStatusBusy}
	execution := &models.RunnerJobExecution{
		ID: uuid.New(), RunnerID: runner.ID, JobID: uuid.New(), JobType: models.JobTypeAnsibleJob,
		Attempt: 1, Status: models.JobExecutionStatusRunning, StartedAt: &now,
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.APIKey{})
		db.Where("id = ?", execution.ID).Delete(&models.RunnerJobExecution{})
		db.Where("id = ?", runner.ID).Delete(&models.Runner{})
		db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
		db.Where("id = ?", org.ID).Delete(&models.Organization{})
		db.Where("id = ?", user.ID).Delete(&models.User{})
	})
	for _, row := range []any{org, user, pool, runner, execution} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, token, err := keys.CreateRunnerToken(user.ID, runner.ID, org.ID, pool.ID, "claims-"+tag)
	if err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	rs, err := loadRedisStartup()
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	bypassStorageStartup(t)
	srv, _, redisClient, err := newAPIServer(t.Context(), defaultConfig(), db, nil, rs, routeServices{auth: authService, apiKey: keys, metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	if redisClient != nil {
		t.Cleanup(func() { _ = redisClient.Close() })
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+execution.JobID.String()+"/complete",
		strings.NewReader(`{"runner_id":"`+runner.ID.String()+`","attempt":1,"status":"failed"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, req)
	served := metricstest.Scrape(t, m.Handler())
	if v, _ := served.Value("stackweaver_work_claims_total", "kind", "ansible_job", "outcome", "failed"); v != 1 {
		t.Errorf("%v claims counted after the report, want 1 (HTTP %d: %s)", v, w.Code, w.Body)
	}
}
