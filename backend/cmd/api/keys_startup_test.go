// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

func TestWrongEncryptionKeyRefusesBeforeWriting(t *testing.T) {
	bin := apiBinary(t)
	for _, fixture := range []string{"encrypted column", "sealed state only"} {
		t.Run(fixture, func(t *testing.T) {
			for _, entry := range []string{"migrate", "serve"} {
				t.Run(entry, func(t *testing.T) {
					db, dsn := schematest.StartupDatabase(t)
					if err := testschema.Ensure(db); err != nil {
						t.Fatal(err)
					}
					org := &models.Organization{Name: "startup-proof"}
					project := &models.Project{Name: "startup-proof"}
					workspace := &models.Workspace{Name: "startup-proof"}
					if err := db.Create(org).Error; err != nil {
						t.Fatal(err)
					}
					project.OrganizationID = org.ID
					if err := db.Create(project).Error; err != nil {
						t.Fatal(err)
					}
					workspace.ProjectID = project.ID
					if err := db.Create(workspace).Error; err != nil {
						t.Fatal(err)
					}
					rowSQL, id, location, storeEnvironment := seedStartupKeyEvidence(t, db, workspace.ID, fixture)
					rowBefore := startupEvidenceRow(t, db, rowSQL, id)
					schemaBefore := catalogSnapshot(t, db)
					ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
					defer cancel()
					var args []string
					if entry == "migrate" {
						args = []string{"migrate"}
					}
					cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: runs the API this test built
					cmd.Dir = t.TempDir()
					key := make([]byte, 32)
					rand.Read(key)
					cmd.Env = append(schematest.DatabaseEnvironment(dsn), "ENCRYPTION_KEY="+hex.EncodeToString(key))
					cmd.Env = append(cmd.Env, storeEnvironment...)
					// Without the key check, this stops the API after the migration and before external services.
					// The API reads it only then: a setting it checks at its start would hide the key check.
					cmd.Env = append(cmd.Env, "STACKWEAVER_SESSION_IDLE_TIMEOUT=invalid")
					out, err := cmd.CombinedOutput()
					var exit *exec.ExitError
					if errors.As(err, &exit) {
						if exit.ExitCode() != 1 || !bytes.Contains(out, []byte("ENCRYPTION_KEY")) ||
							!bytes.Contains(out, []byte("keys")) || !bytes.Contains(out, []byte(location)) {
							t.Errorf("%s exited %d without the startup key refusal", entry, exit.ExitCode())
						}
					} else if err == nil {
						t.Errorf("%s accepted a key that cannot open the stored evidence", entry)
					} else {
						t.Errorf("running %s: %v (context: %v)", entry, err, ctx.Err())
					}
					if catalogSnapshot(t, db) != schemaBefore {
						t.Error("the process changed schema_version or created database tables")
					}
					if startupEvidenceRow(t, db, rowSQL, id) != rowBefore {
						t.Error("the process changed the evidence row")
					}
					if entry == "migrate" {
						ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
						defer cancel()
						correct := exec.CommandContext(ctx, bin, "migrate") //nolint:gosec // G204: runs the API this test built
						correct.Dir = cmd.Dir
						// The legacy fixtures were sealed with the development key.
						correct.Env = append(append(schematest.DatabaseEnvironment(dsn), storeEnvironment...), "DEV_INSECURE_KEY=1")
						if err := correct.Run(); err != nil {
							t.Fatalf("migrating with the key that opens the stored evidence: %v", err)
						}
						var registered int
						if err := db.Raw("SELECT count(*) FROM encryption_keys WHERE active").Scan(&registered).Error; err != nil || registered != 1 {
							t.Fatal("the successful migration did not register the active key")
						}
					}
				})
			}
		})
	}
}

// A process with the right key and without the storage settings cannot check the key against a stored
// object. It stops, and says that the storage settings can be the cause.
func TestMigrationWithoutStorageNamesTheStorageSettings(t *testing.T) {
	bin := apiBinary(t)
	db, dsn := schematest.StartupDatabase(t)
	if err := testschema.Ensure(db); err != nil {
		t.Fatal(err)
	}
	f := newVerifyFixtureOnDB(t, db)
	rowSQL, id, _, storeEnvironment := seedStartupKeyEvidence(t, db, f.workspace.ID, "sealed state only")
	rowBefore, schemaBefore := startupEvidenceRow(t, db, rowSQL, id), catalogSnapshot(t, db)
	migrate := func(environment ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), bin, "migrate") //nolint:gosec // G204: runs the API this test built
		cmd.Dir = t.TempDir()
		cmd.Env = append(append(schematest.DatabaseEnvironment(dsn), "DEV_INSECURE_KEY=1"), environment...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := migrate("STORAGE_ENDPOINT=127.0.0.1:1", "STORAGE_ACCESS_KEY=fixture", "STORAGE_SECRET_KEY=fixture")
	if err == nil {
		t.Fatal("the migration accepted a key it could not check")
	}
	for _, want := range []string{"STORAGE_ settings", "ENCRYPTION_KEY", "state"} {
		if !strings.Contains(out, want) {
			t.Errorf("the refusal does not name %q", want)
		}
	}
	if catalogSnapshot(t, db) != schemaBefore || startupEvidenceRow(t, db, rowSQL, id) != rowBefore {
		t.Error("the refused migration changed the database")
	}
	if out, err := migrate(storeEnvironment...); err != nil {
		t.Fatalf("migrating with the storage settings: %v\n%s", err, out)
	}
}

func seedStartupKeyEvidence(t *testing.T, db *gorm.DB, workspaceID, fixture string) (query, id, location string, environment []string) {
	t.Helper()
	if fixture == "encrypted column" {
		row := &models.Variable{
			WorkspaceID: workspaceID, Key: "secret", Sensitive: true, Encrypted: true,
			Value: legacy.Values(t)["variables.value"].Ciphertext,
		}
		if err := db.Create(row).Error; err != nil {
			t.Fatal("inserting the encrypted variable fixture")
		}
		return "SELECT to_jsonb(v)::text FROM variables v WHERE id = ?", row.ID, "variables", nil
	}

	row := &models.StateVersion{WorkspaceID: workspaceID, Version: 1}
	if err := db.Create(row).Error; err != nil {
		t.Fatal("inserting the state version fixture")
	}
	ciphertext := legacy.Values(t)["legacy state"].Ciphertext
	if ciphertext == "" {
		t.Fatal("missing legacy state fixture")
	}
	const bucket = "startup-proof"
	objectPath := "/" + bucket + "/" + row.ObjectKey()
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/"+bucket:
			w.WriteHeader(http.StatusOK)
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == objectPath:
			_, _ = w.Write([]byte(ciphertext))
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			http.NotFound(w, r)
		default:
			t.Error("the process attempted to write to the object store")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(store.Close)
	return "SELECT to_jsonb(v)::text FROM state_versions v WHERE id = ?", row.ID, "state", []string{
		"STORAGE_ENDPOINT=" + strings.TrimPrefix(store.URL, "http://"),
		"STORAGE_ACCESS_KEY=fixture", "STORAGE_SECRET_KEY=fixture", "STORAGE_BUCKET=" + bucket,
	}
}

func startupEvidenceRow(t *testing.T, db *gorm.DB, query, id string) string {
	t.Helper()
	var row string
	if err := db.Raw(query, id).Scan(&row).Error; err != nil {
		t.Fatal("reading the evidence row")
	}
	return row
}
