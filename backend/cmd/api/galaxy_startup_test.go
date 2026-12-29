// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateRejectsInvalidTokenBearingGalaxyURL(t *testing.T) {
	for _, raw := range []string{"http://hub.example/api/", "https://:443/api/"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("STACKWEAVER_GALAXY_SERVERS", "hub="+raw)
			t.Setenv("STACKWEAVER_GALAXY_SERVER_HUB_TOKEN", "test-token")
			t.Setenv("STACKWEAVER_GALAXY_ALLOW_INSECURE_HTTP", "false")
			t.Setenv("CONFIG_PATH", filepath.Join(t.TempDir(), "missing.yaml"))
			var stderr bytes.Buffer
			if code := runMigrate(nil, &stderr); code != 1 || !strings.Contains(stderr.String(), "Galaxy server") ||
				!strings.Contains(stderr.String(), "https") || strings.Contains(stderr.String(), "test-token") {
				t.Errorf("migrate = %d, want a Galaxy URL error without the token: %s", code, &stderr)
			}
		})
	}
}

// The same HTTP URL is refused in TestMigrateRejectsInvalidTokenBearingGalaxyURL. Reaching
// config loading here shows that the opt-in lets that URL pass the startup check.
func TestMigrateAllowsTokenBearingGalaxyHTTPWithOptIn(t *testing.T) {
	t.Setenv("STACKWEAVER_GALAXY_SERVERS", "hub=http://hub.example/api/")
	t.Setenv("STACKWEAVER_GALAXY_SERVER_HUB_TOKEN", "test-token")
	t.Setenv("STACKWEAVER_GALAXY_ALLOW_INSECURE_HTTP", "true")
	t.Setenv("CONFIG_PATH", filepath.Join(t.TempDir(), "missing.yaml"))
	var stderr bytes.Buffer
	if code := runMigrate(nil, &stderr); code != 1 || !strings.Contains(stderr.String(), "reading config file") ||
		strings.Contains(stderr.String(), "test-token") {
		t.Errorf("migrate = %d, want the configuration file error after Galaxy validation: %s", code, &stderr)
	}
}
