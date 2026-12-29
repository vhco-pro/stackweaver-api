// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/michielvha/stackweaver/core/envfile"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func configureStorageCommandTest(t *testing.T, server *httptest.Server) {
	t.Helper()
	pg, err := pgx.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	configureStorageCommandDatabase(t, pg)
	for name, value := range map[string]string{
		"STORAGE_BACKEND": "s3", "STORAGE_ENDPOINT": strings.TrimPrefix(server.URL, "http://"),
		"STORAGE_BUCKET": "verify-test", "STORAGE_ACCESS_KEY": "test-key", "STORAGE_SECRET_KEY": "test-secret",
		"STORAGE_FORCE_PATH_STYLE": "true", "STORAGE_USE_SSL": "false",
	} {
		t.Setenv(name, value)
	}
}

// configureStorageCommandDatabase points a command at the database, without a file of settings or a
// storage encryption key.
func configureStorageCommandDatabase(t *testing.T, pg *pgx.ConnConfig) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte("{}"), 0o600))
	for name, value := range map[string]string{
		"CONFIG_PATH": configPath, envfile.Var: "",
		"DATABASE_HOST": pg.Host, "DATABASE_PORT": strconv.Itoa(int(pg.Port)),
		"DATABASE_NAME": pg.Database, "DATABASE_USER": pg.User, "DATABASE_PASSWORD": pg.Password,
		"DATABASE_SSLMODE": "disable", "DATABASE_SCHEMA": "public",
		"DATABASE_SSLROOTCERT": "", "DATABASE_SSLCERT": "", "DATABASE_SSLKEY": "",
		"ENCRYPTION_KEY": "", "DEV_INSECURE_KEY": "",
	} {
		t.Setenv(name, value)
	}
}

func TestStorageVerifyFlags(t *testing.T) {
	f, other := newVerifyFixture(t), newVerifyFixture(t)
	second := &models.Workspace{ProjectID: f.project.ID, Name: "second"}
	createVerifyRow(t, f.db, second, &second.ID)
	older, newest := f.saveState(t, 1), f.saveState(t, 2)
	foreign := other.saveState(t, 1)
	config := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
	createVerifyRow(t, f.db, config, &config.ID)

	const unscopedHint = "To check for state whose workspace is absent from the database, run without --workspace or --organization."
	for _, tc := range []struct {
		name       string
		flags      []string
		stats      []string
		prefixes   []string
		exit       int
		diagnostic string
	}{
		{
			"organization",
			[]string{"--organization", f.org.ID.String(), "--json"},
			[]string{older.ObjectKey(), newest.ObjectKey(), config.TarballKey()},
			[]string{models.WorkspaceStoragePrefix(f.workspace.ID) + "state/", models.WorkspaceStoragePrefix(second.ID) + "state/"},
			0, unscopedHint,
		},
		{
			"workspace",
			[]string{"--workspace", other.workspace.ID},
			[]string{foreign.ObjectKey()},
			[]string{models.WorkspaceStoragePrefix(other.workspace.ID) + "state/"},
			0, "",
		},
		{"scope mismatch", []string{"--organization", f.org.ID.String(), "--workspace", other.workspace.ID}, nil, nil, 2, "workspace is outside the selected organization"},
		{"unknown workspace", []string{"--workspace", "ws-" + uuid.NewString()}, nil, nil, 2, "run without --workspace or --organization"},
		{"unknown organization", []string{"--organization", uuid.NewString()}, nil, nil, 2, "organization is absent from the database. " + unscopedHint},
		{"latest configuration", []string{"--latest-only", "--kinds", "configuration"}, nil, nil, 2, "flags select no storage checks"},
		{"workspace registry", []string{"--workspace", f.workspace.ID, "--kinds", "provider-binary"}, nil, nil, 2, "flags select no storage checks"},
		{
			"kinds",
			[]string{"--organization", f.org.ID.String(), "--kinds", "configuration"},
			[]string{config.TarballKey()},
			nil,
			0, unscopedHint,
		},
		{
			"latest",
			[]string{"--workspace", f.workspace.ID, "--latest-only"},
			[]string{newest.ObjectKey()},
			[]string{models.WorkspaceStoragePrefix(f.workspace.ID) + "state/"},
			0, "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var stats, prefixes []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodHead && r.URL.Path == "/verify-test":
				case r.Method == http.MethodHead:
					stats = append(stats, strings.TrimPrefix(r.URL.Path, "/verify-test/"))
					w.Header().Set("Content-Length", "1")
				case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
					prefixes = append(prefixes, r.URL.Query().Get("prefix"))
					writeEmptyS3Page(w, "")
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			configureStorageCommandTest(t, server)

			var stdout, stderr bytes.Buffer
			exit := runStorage(append([]string{"verify"}, tc.flags...), &stdout, &stderr)
			require.Equal(t, tc.exit, exit, "%s\n%s", &stdout, &stderr)
			if tc.diagnostic != "" {
				require.Contains(t, stderr.String(), tc.diagnostic)
			} else {
				require.NotContains(t, stderr.String(), unscopedHint)
			}
			if tc.exit == 2 {
				require.Empty(t, stdout.String())
			}
			if slices.Contains(tc.flags, "--json") {
				require.True(t, json.Valid(stdout.Bytes()), "%s", &stdout)
			}
			mu.Lock()
			defer mu.Unlock()
			require.ElementsMatch(t, tc.stats, stats)
			require.ElementsMatch(t, tc.prefixes, prefixes)
		})
	}
}

func TestStorageVerifyFailOnOnlyChangesExit(t *testing.T) {
	f := newVerifyFixture(t)
	version := f.saveState(t, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/verify-test":
		case r.Method == http.MethodHead && r.URL.Path == "/verify-test/"+version.ObjectKey():
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			writeEmptyS3Page(w, "")
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	configureStorageCommandTest(t, server)

	args := []string{"verify", "--workspace", f.workspace.ID, "--live", "--json"}
	var normal, custom, diagnostics bytes.Buffer
	require.Equal(t, 1, runStorage(args, &normal, &diagnostics), "%s\n%s", &normal, &diagnostics)
	require.Equal(t, 0, runStorage(append(args, "--fail-on", "in-flight"), &custom, &diagnostics), "%s", &diagnostics)
	require.Equal(t, normal.String(), custom.String())
	custom.Reset()
	require.Equal(t, 1, runStorage(append(args, "--fail-on", "state-lost,state-unseen,state-unfinalized,blocked,registry,in-flight"), &custom, &diagnostics), diagnostics.String())
	require.Equal(t, normal.String(), custom.String())
	assertStorageJSON(t, &normal, version.ObjectKey())
}

func TestStorageVerifyJSONWithLegacyStorageConfig(t *testing.T) {
	f := newVerifyFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/verify-test" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	configureStorageCommandTest(t, server)
	t.Setenv("LOG_LEVEL", "warn")
	t.Setenv("STORAGE_ENDPOINT", "")
	t.Setenv("MINIO_ENDPOINT", strings.TrimPrefix(server.URL, "http://"))

	bin := apiBinary(t)
	cmd := exec.CommandContext(t.Context(), bin, "storage", "verify", "--workspace", f.workspace.ID, "--kinds", "held", "--json") //nolint:gosec // Runs the API binary built for this test.
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Env = &stdout, &stderr, os.Environ()
	require.NoError(t, cmd.Run(), "%s\n%s", &stdout, &stderr)
	var report verificationReport
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &report), "%s", &stdout)
	require.True(t, report.Complete)
	require.Empty(t, report.Findings)
	require.Contains(t, stderr.String(), "MINIO_ENDPOINT is deprecated")
}

func assertStorageJSON(t *testing.T, body io.Reader, key string) {
	t.Helper()
	var report struct {
		Complete bool
		Counts   map[string]int
		Findings []struct{ Class, Key string }
	}
	decoder := json.NewDecoder(body)
	require.NoError(t, decoder.Decode(&report))
	require.ErrorIs(t, decoder.Decode(new(any)), io.EOF)
	require.True(t, report.Complete)
	require.Len(t, report.Findings, 1)
	require.Equal(t, key, report.Findings[0].Key)
	require.Equal(t, "state-lost", report.Findings[0].Class)
	for class, count := range report.Counts {
		if class == "state-lost" {
			require.Equal(t, 1, count)
		} else {
			require.Zero(t, count, class)
		}
	}
	require.Equal(t, 1, report.Counts["state-lost"])
}

func writeEmptyS3Page(w http.ResponseWriter, next string) {
	w.Header().Set("Content-Type", "application/xml")
	_, _ = fmt.Fprint(w, "<ListBucketResult>")
	if next != "" {
		_, _ = fmt.Fprintf(w, "<IsTruncated>true</IsTruncated><NextContinuationToken>%s</NextContinuationToken>", next)
	}
	_, _ = fmt.Fprint(w, "</ListBucketResult>")
}
