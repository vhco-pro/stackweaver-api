// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestStorageVerifyReadOnlyS3(t *testing.T) {
	f := newVerifyFixture(t)
	version := f.saveState(t, 1)
	unseen := models.StateObjectKey(f.workspace.ID, 9)
	for _, tc := range []struct {
		name      string
		exit      int
		operation string
	}{
		{"complete", 0, ""},
		{"missing bucket", 2, "bucket"},
		{"denied Stat", 3, "stat"},
		{"third page denied", 3, "list"},
		{"denied read", 3, "read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == http.MethodHead && r.URL.Path == "/verify-test":
					requests = append(requests, "bucket")
					if tc.operation == "bucket" {
						w.WriteHeader(http.StatusNotFound)
					}
				case r.Method == http.MethodHead && r.URL.Path == "/verify-test/"+version.ObjectKey():
					requests = append(requests, "stat")
					if tc.operation == "stat" {
						w.WriteHeader(http.StatusForbidden)
					} else {
						w.Header().Set("Content-Length", "1")
					}
				case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
					if got := r.URL.Query().Get("prefix"); got != models.WorkspaceStoragePrefix(f.workspace.ID)+"state/" {
						t.Errorf("unexpected list prefix %q", got)
					}
					token := r.URL.Query().Get("continuation-token")
					requests = append(requests, "list:"+token)
					switch token {
					case "":
						writeEmptyS3Page(w, "second")
					case "second":
						writeEmptyS3Page(w, "third")
					case "third":
						switch tc.operation {
						case "list":
							w.WriteHeader(http.StatusForbidden)
						case "read":
							_, _ = fmt.Fprintf(w, "<ListBucketResult><Contents><Key>%s</Key></Contents></ListBucketResult>", unseen)
						default:
							writeEmptyS3Page(w, "")
						}
					default:
						t.Errorf("unexpected list token %q", token)
						w.WriteHeader(http.StatusBadRequest)
					}
				case r.Method == http.MethodGet && r.URL.Path == "/verify-test/"+unseen:
					requests = append(requests, "read")
					w.WriteHeader(http.StatusForbidden)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			configureStorageCommandTest(t, server)
			if tc.operation == "read" {
				t.Setenv("ENCRYPTION_KEY", strings.Repeat("01", 32))
			}

			var stdout, stderr bytes.Buffer
			exit := runStorage([]string{"verify", "--workspace", f.workspace.ID}, &stdout, &stderr)
			require.Equal(t, tc.exit, exit, "%s\n%s", &stdout, &stderr)
			mu.Lock()
			defer mu.Unlock()
			switch tc.operation {
			case "bucket":
				require.Equal(t, []string{"bucket"}, requests)
				require.Empty(t, stdout.String())
				require.Contains(t, stderr.String(), "opening the existing bucket")
			case "stat":
				require.Equal(t, []string{"bucket", "stat"}, requests)
			default:
				expected := []string{"bucket", "stat", "list:", "list:second", "list:third"}
				if tc.operation == "read" {
					expected = append(expected, "read")
				}
				require.Equal(t, expected, requests)
			}
			if exit == 3 {
				require.Contains(t, stderr.String(), "storage request failed")
				require.Contains(t, stdout.String(), "Storage check incomplete.")
				require.Contains(t, stdout.String(), "state-lost: 0\n")
				require.Contains(t, stdout.String(), "state-unseen: 0\n")
				require.NotContains(t, stdout.String(), "  state-")
			}
		})
	}
}

func TestStorageVerifyReadOnlyTransactionAndJSONDiagnostics(t *testing.T) {
	f := newVerifyFixture(t)
	version := f.saveState(t, 1)
	var stdout, stderr bytes.Buffer
	pg, err := pgx.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	db, err := openStorageDatabase(t.Context(), repository.Config{
		Host: pg.Host, Port: int(pg.Port), DBName: pg.Database, User: pg.User, Password: pg.Password, SSLMode: "disable",
	}, &stderr, time.Nanosecond)
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, pool.Close()) })
	const callbackName = "verify_test_read_only"
	var checked int
	callback := db.Callback().Row()
	require.NoError(t, callback.Before("gorm:row").Register(callbackName, func(tx *gorm.DB) {
		var readOnly string
		err := tx.Statement.ConnPool.QueryRowContext(tx.Statement.Context, "SHOW transaction_read_only").Scan(&readOnly)
		require.NoError(t, err)
		require.Equal(t, "on", readOnly)
		checked++
	}))
	defer func() { require.NoError(t, callback.Remove(callbackName)) }()
	require.NoError(t, f.store.Delete(t.Context(), version.ObjectKey()))

	exit := runStorageVerification(t.Context(), db, f.store, &stdout, &stderr, nil, verificationOptions{
		scope: storageverify.Scope{OrganizationID: f.org.ID, WorkspaceID: f.workspace.ID}, json: true,
	})
	require.Equal(t, 1, exit, "%s\n%s", &stdout, &stderr)
	require.Positive(t, checked)
	assertStorageJSON(t, &stdout, version.ObjectKey())
	require.Contains(t, stderr.String(), "SLOW SQL")
	require.Regexp(t, `(?im)^\[.*\] SELECT .+state_versions`, stderr.String())
	require.NotRegexp(t, `(?im)^\[.*\] (INSERT|UPDATE|DELETE|TRUNCATE|CREATE|DROP|ALTER)\b`, stderr.String())
}
