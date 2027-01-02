// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"os"
	"strings"
	"testing"
)

func TestStartupRefusesBadStorageQuota(t *testing.T) {
	t.Setenv("STORAGE_QUOTA", "lots")
	if err := configureStorageQuota(os.Getenv); err == nil || !strings.Contains(err.Error(), "STORAGE_QUOTA") {
		t.Fatalf("startup storage quota error = %v, want an error naming STORAGE_QUOTA", err)
	}
}

// TestMigrateRefusesBadSettings proves that the migration command refuses a setting the API would not
// start with, before it opens the database: after the migration the previous release refuses to start too.
func TestMigrateRefusesBadSettings(t *testing.T) {
	for name, value := range map[string]string{
		"STORAGE_QUOTA":      "lots",
		"TRUSTED_PROXY_HOPS": "many",

		"STACKWEAVER_IDENTITY_CHECK_INTERVAL": "abc",
		"STACKWEAVER_IDENTITY_MAX_STALENESS":  "1m",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("DATABASE_HOST", "127.0.0.1")
			t.Setenv("DATABASE_PORT", "1")
			t.Setenv(name, value)
			var stderr strings.Builder
			if code := runMigrate(nil, &stderr); code != 1 || !strings.Contains(stderr.String(), name) {
				t.Errorf("migrate exited %d with %q, want 1 and an error naming %s", code, stderr.String(), name)
			}
		})
	}
}
