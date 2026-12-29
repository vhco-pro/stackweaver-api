// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// fakeBucket answers the S3 requests an upload needs: HeadBucket and PutObject.
type fakeBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[r.URL.Path] = body
}

func (f *fakeBucket) stored(prefix string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key, body := range f.objects {
		if strings.HasPrefix(key, prefix) {
			return body
		}
	}
	return nil
}

// useStorageAt points the server's storage configuration at an S3 endpoint.
func useStorageAt(t *testing.T, address string) {
	t.Helper()
	for k, v := range map[string]string{
		"STORAGE_BACKEND": "s3", "STORAGE_ENDPOINT": address, "STORAGE_ACCESS_KEY": "test",
		"STORAGE_SECRET_KEY": "test-secret", "STORAGE_BUCKET": "stackweaver",
		"STORAGE_USE_SSL": "false", "STORAGE_FORCE_PATH_STYLE": "true",
	} {
		t.Setenv(k, v)
	}
}

// TestSnapshotUploadsOnceStorageBecomesReachable: an API that starts before its object store answers
// keeps trying, reports it on /readyz and not on /livez, and takes a job's playbook snapshot once
// the store is there, in the same process.
func TestSnapshotUploadsOnceStorageBecomesReachable(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	// A port nothing listens on until the store "starts".
	var listen net.ListenConfig
	reserved, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	t.Setenv("CACHE_JANITOR", "off")
	useStorageAt(t, address)

	db, err := dbtest.Open(t, dsn, &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}

	tag := uuid.NewString()
	org := &models.Organization{ID: uuid.New(), Name: "storage-" + tag, Email: tag + "@example.invalid"}
	project := &models.Project{ID: uuid.New(), OrganizationID: org.ID, Name: "storage-" + tag}
	playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project.ID, Name: "storage-" + tag, LastSnapshotSequence: 1}
	pool := &models.AgentPool{ID: uuid.New(), OrganizationID: org.ID, Name: "storage-" + tag, Kind: models.AgentPoolKindCustomer}
	runner := &models.Runner{ID: uuid.New(), OrganizationID: &org.ID, AgentPoolID: &pool.ID, Name: "storage-" + tag, Kind: models.AgentPoolKindCustomer, Status: models.RunnerStatusBusy}
	item := &models.WorkItem{
		OrganizationID: org.ID, ProjectID: &project.ID, Kind: models.WorkItemPlaybookSnapshot,
		PlaybookID: &playbook.ID, Status: models.WorkItemStatusRunning, AgentPoolID: &pool.ID,
		RunnerID: &runner.ID, Attempt: 1, PlaybookSnapshotSequence: 1,
	}
	t.Cleanup(func() {
		db.Where("organization_id = ?", org.ID).Delete(&models.APIKey{})
		db.Where("playbook_id = ?", playbook.ID).Delete(&models.PlaybookSnapshotUpload{})
		db.Where("id = ?", item.ID).Delete(&models.WorkItem{})
		db.Unscoped().Where("id = ?", playbook.ID).Delete(&models.AnsiblePlaybook{})
		db.Where("id = ?", runner.ID).Delete(&models.Runner{})
		db.Where("id = ?", pool.ID).Delete(&models.AgentPool{})
		db.Unscoped().Where("id = ?", project.ID).Delete(&models.Project{})
		db.Unscoped().Where("id = ?", org.ID).Delete(&models.Organization{})
	})
	for _, row := range []any{org, project, playbook, pool, runner, item} {
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
	}

	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, token, err := keys.CreateJobToken(org.ID, &pool.ID, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: item.ID, RunnerID: runner.ID, Attempt: 1}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	authService := auth.NewService(repository.NewUserRepository(db))
	authService.SetAPIKeyService(keys)
	rs, err := loadRedisStartup()
	if err != nil {
		t.Fatal(err)
	}
	srv, _, redisClient := newAPIServer(t.Context(), defaultConfig(), db, sqlDB, rs, routeServices{auth: authService, apiKey: keys})
	if redisClient != nil {
		t.Cleanup(func() { _ = redisClient.Close() })
	}

	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		return w.Code, w.Body.String()
	}
	archive := []byte("\x1f\x8b\x08 a playbook snapshot")
	upload := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v2/runner/jobs/"+item.ID+"/snapshot", bytes.NewReader(archive))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(runnercontract.HeaderSnapshotCommit, "0123456789abcdef0123456789abcdef01234567")
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, req)
		return w
	}

	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, `"storage"`) {
		t.Errorf("/readyz without storage = %d %s, want 503 naming storage", code, body)
	}
	if code, body := get("/livez"); code != http.StatusOK {
		t.Errorf("/livez without storage = %d %s, want 200", code, body)
	}
	if w := upload(); w.Code < http.StatusInternalServerError {
		t.Errorf("upload without storage = %d %s, want a server error", w.Code, w.Body)
	}

	var again net.ListenConfig
	ln, err := again.Listen(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	bucket := &fakeBucket{objects: map[string][]byte{}}
	store := &httptest.Server{Listener: ln, Config: &http.Server{Handler: bucket, ReadHeaderTimeout: time.Second}}
	store.Start()
	t.Cleanup(store.Close)

	deadline := time.Now().Add(45 * time.Second)
	for code, body := get("/readyz"); code != http.StatusOK; code, body = get("/readyz") {
		if time.Now().After(deadline) {
			t.Fatalf("/readyz stayed %d %s after storage became reachable", code, body)
		}
		time.Sleep(200 * time.Millisecond)
	}

	if w := upload(); w.Code >= http.StatusMultipleChoices {
		t.Fatalf("upload after storage became reachable = %d %s", w.Code, w.Body)
	}
	stored := bucket.stored("/stackweaver/playbooks/" + playbook.ID.String() + "/")
	if stored == nil {
		t.Fatal("no snapshot reached the store")
	}
	if bytes.Contains(stored, []byte("a playbook snapshot")) {
		t.Error("the snapshot is stored unsealed")
	}
}

// TestStorageOutageAfterConnectingKeepsTheAPIReady: readiness waits for the first connection only, so
// a store that goes away later does not take every replica out of service.
func TestStorageOutageAfterConnectingKeepsTheAPIReady(t *testing.T) {
	bucket := &fakeBucket{objects: map[string][]byte{}}
	server := httptest.NewServer(bucket)
	s := connectStorage(t.Context(), storage.Config{Backend: "s3", S3: storage.S3Config{
		Endpoint: strings.TrimPrefix(server.URL, "http://"), Region: "garage", Bucket: "stackweaver",
		AccessKeyID: "test", SecretAccessKey: "test-secret", ForcePathStyle: true,
	}})
	if !s.Connected() {
		t.Fatal("a store that answers is not connected when connectStorage returns")
	}
	server.Close()
	if err := s.Put(t.Context(), "runs/run-x/logs/plan.log", []byte("log")); err == nil {
		t.Error("a write to a stopped store succeeded")
	}
	if !s.Connected() {
		t.Error("an outage disconnected the client")
	}
}
