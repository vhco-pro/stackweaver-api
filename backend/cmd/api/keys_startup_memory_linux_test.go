// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestFirstMigrationFitsSavedPlanUnderChartMemoryLimit(t *testing.T) {
	testFirstMigrationMemory(t, "SW_MIGRATION_SAVED_PLAN_FIXTURE", handlers.MaxPlanFileBytes, false)
}

func TestFirstMigrationFitsConfigurationCaptureUnderChartMemoryLimit(t *testing.T) {
	testFirstMigrationMemory(t, "SW_MIGRATION_CONFIGURATION_FIXTURE", runnercontract.MaxSnapshotBytes, true)
}

func testFirstMigrationMemory(t *testing.T, fixtureEnv string, size int, capture bool) {
	t.Helper()
	if path := os.Getenv(fixtureEnv); path != "" {
		ring, err := crypto.NewKeyring(make([]byte, 32))
		if err != nil {
			t.Fatal("building the fixture keyring")
		}
		ciphertext, err := ring.EncryptAtRest(make([]byte, size))
		if err != nil {
			t.Fatal("sealing the object fixture")
		}
		if err := os.WriteFile(path, ciphertext, 0o600); err != nil {
			t.Fatal("writing the object fixture")
		}
		return
	}

	bin := apiBinary(t)
	db, dsn := schematest.StartupDatabase(t)
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	org := models.Organization{Name: "saved-plan-startup-proof"}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal("creating the saved plan organization")
	}
	project := models.Project{Name: "saved-plan-startup-proof", OrganizationID: org.ID}
	if err := db.Create(&project).Error; err != nil {
		t.Fatal("creating the saved plan project")
	}
	ws := models.Workspace{Name: "saved-plan-startup-proof", ProjectID: project.ID}
	if err := db.Create(&ws).Error; err != nil {
		t.Fatal("creating the saved plan workspace")
	}
	var objectKeys []string
	for range 2 {
		if capture {
			config := models.ConfigurationVersion{WorkspaceID: ws.ID, Status: models.ConfigurationVersionStatusUploaded}
			if err := db.Create(&config).Error; err != nil {
				t.Fatal("creating the configuration version:", err)
			}
			key := models.ConfigurationCaptureKey(config.ID, "startup")
			if err := db.Model(&config).Update("archive_key", key).Error; err != nil {
				t.Fatal("binding the configuration capture:", err)
			}
			objectKeys = append(objectKeys, key)
			continue
		}
		run := models.Run{WorkspaceID: ws.ID}
		if err := db.Create(&run).Error; err != nil {
			t.Fatal("creating the saved plan run")
		}
		objectKeys = append(objectKeys, models.RunPlanFileKey(run.ID))
	}
	// Keep the fixture writer's allocations out of the parent process's
	// footprint, which Linux can include in a child's peak RSS at exec.
	dir := t.TempDir()
	path := filepath.Join(dir, "sealed-object")
	fixture := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$") //nolint:gosec // G204: re-executes this test binary
	fixture.Env = append(os.Environ(), fixtureEnv+"="+path)
	if err := fixture.Run(); err != nil {
		t.Fatal("building the sealed object fixture:", err)
	}

	const bucket = "saved-plan"
	var reads atomic.Int32
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/"+bucket:
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && (r.URL.Path == "/"+bucket+"/"+objectKeys[0] || r.URL.Path == "/"+bucket+"/"+objectKeys[1]):
			reads.Add(1)
			http.ServeFile(w, r, path)
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			if capture {
				_, _ = fmt.Fprint(w, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
				return
			}
			_, _ = fmt.Fprintf(w, "<ListBucketResult><Contents><Key>%s</Key></Contents><Contents><Key>%s</Key></Contents></ListBucketResult>",
				objectKeys[0], objectKeys[1])
		default:
			t.Errorf("unexpected request during migration: %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer store.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "migrate") //nolint:gosec // G204: runs the API this test built
	cmd.Dir = dir
	cmd.Env = append(schematest.DatabaseEnvironment(dsn),
		"DEV_INSECURE_KEY=1",
		"STORAGE_ENDPOINT="+strings.TrimPrefix(store.URL, "http://"),
		"STORAGE_ACCESS_KEY=fixture", "STORAGE_SECRET_KEY=fixture", "STORAGE_BUCKET="+bucket,
	)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	peak, err := peakMemory(cmd)
	if err != nil {
		t.Fatalf("migrating with large sealed objects: %v\n%s", err, &output)
	}
	const chartMemoryMiB = 512
	if peak == 0 || peak >= chartMemoryMiB {
		t.Fatalf("migration peak RSS was %d MiB, want below %d MiB", peak, chartMemoryMiB)
	}
	if count := reads.Load(); count != 2 {
		t.Fatalf("the migration read %d of 2 object samples", count)
	}
	t.Logf("migration peak RSS was %d MiB", peak)
}
