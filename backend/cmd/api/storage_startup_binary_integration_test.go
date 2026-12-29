// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestStorageRefusalStopsAPI runs the built API on storage it must refuse. Redis is down in every
// case, so the wait for storage may not count the wait for Redis. The processes run side by side,
// because each retries for a minute.
func TestStorageRefusalStopsAPI(t *testing.T) {
	trustStorageEmulators(t)
	db := dbtest.Throwaway(t, "sw_storage_binary_", &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	require.NoError(t, testschema.Ensure(db))
	pg, err := pgx.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	require.NoError(t, db.Raw("SELECT current_database()").Scan(&pg.Database).Error)
	apiBinary(t)

	listener := listenLoopback(t)
	closed := listener.Addr().String()
	require.NoError(t, listener.Close())
	closedHost, closedPort, _ := strings.Cut(closed, ":")
	base := map[string]string{
		"DATABASE_HOST": pg.Host, "DATABASE_PORT": strconv.Itoa(int(pg.Port)), "DATABASE_NAME": pg.Database,
		"DATABASE_USER": pg.User, "DATABASE_PASSWORD": pg.Password, "DATABASE_SSLMODE": "disable",
		"REDIS_HOST": closedHost, "REDIS_PORT": closedPort, "REDIS_STARTUP_WAIT": "5s",
		"SERVER_PORT": "0", "DEV_INSECURE_KEY": "1", "SSL_CERT_FILE": storageTestEnv(t, "AZURE_TEST_CA_FILE"),
	}

	// storage gives the settings of a real container with some of them changed.
	storage := func(backend storageBackend, changes map[string]string) map[string]string {
		env := maps.Clone(backend.env)
		env["STORAGE_BUCKET"] = backend.create(t)
		maps.Copy(env, changes)
		return env
	}
	s3, azure := newS3Backend(t), newAzureBackend(t)
	token := "eyJhbGciOiJub25lIn0." + uuid.NewString() + ".x"
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(token), 0o600))

	for _, tc := range []struct {
		name, cause string
		env         map[string]string
		secrets     []string
	}{
		{"s3 unreachable", causeUnreachable, storage(s3, map[string]string{"STORAGE_ENDPOINT": closed}), []string{s3.env["STORAGE_SECRET_KEY"]}},
		{"s3 wrong key", causeAccessDenied, storage(s3, s3.wrongKey), slices.Collect(maps.Values(s3.wrongKey))},
		{"azure wrong key", causeSignIn, storage(azure, azure.wrongKey), slices.Collect(maps.Values(azure.wrongKey))},
		// The proxy is a closed port, so no request leaves the host.
		{"azure identity service unreachable", causeUnreachable, storage(azure, map[string]string{
			"STORAGE_AZURE_ACCOUNT_KEY": "", "AZURE_CLIENT_ID": uuid.NewString(), "AZURE_TENANT_ID": uuid.NewString(),
			"AZURE_FEDERATED_TOKEN_FILE": tokenFile, "AZURE_AUTHORITY_HOST": "https://" + closed + "/", "HTTPS_PROXY": "http://" + closed,
		}), []string{token}},
	} {
		env := maps.Clone(base)
		maps.Copy(env, tc.env)
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, apiBinary(t)) //nolint:gosec // G204: runs the binary this test just built
			cmd.Dir, cmd.Env = t.TempDir(), isolatedEnv(env)
			out, err := cmd.CombinedOutput()
			exit, ok := errors.AsType[*exec.ExitError](err)
			require.True(t, ok, "running the API: %v\n%s", err, out)
			require.Equal(t, 1, exit.ExitCode(), "%s", out)

			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			last := parseStorageLog(t, lines[len(lines)-1])
			for _, c := range storageCauses {
				require.Equal(t, c == tc.cause, strings.Contains(last.Msg, c), "want the cause %q alone in %q", tc.cause, last.Msg)
			}
			var first time.Time // the first storage attempt follows the Redis wait at once
			for _, line := range lines {
				if strings.Contains(line, "Redis startup wait: not connected") {
					first = parseStorageLog(t, line).Time
				}
			}
			require.False(t, first.IsZero(), "the API did not wait for Redis:\n%s", out)
			if took := last.Time.Sub(first); took < 50*time.Second || took > 90*time.Second {
				t.Errorf("the API gave up on storage after %v, want 60 to 90 seconds", took)
			}
			for _, secret := range tc.secrets {
				require.NotContains(t, string(out), secret)
			}
		})
	}
}

type storageLogLine struct {
	Time time.Time
	Msg  string
}

func parseStorageLog(t *testing.T, line string) storageLogLine {
	t.Helper()
	var parsed storageLogLine
	require.NoError(t, json.Unmarshal([]byte(line), &parsed), line)
	return parsed
}
