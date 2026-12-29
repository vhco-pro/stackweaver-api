// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The effective write timeout, which the auth proxy's team sync budget follows, is the YAML value,
// overridden by SERVER_WRITE_TIMEOUT, and thirty seconds when neither is set. Zero and negative
// values pass through: they mean no write deadline.
func TestServerWriteTimeout_YAMLEnvironmentAndDefault(t *testing.T) {
	yaml := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(yaml, []byte("server:\n  write_timeout: 9s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(empty, []byte("server:\n  port: 8022\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file, env string
		want            time.Duration
	}{
		{"the default", empty, "", 30 * time.Second},
		{"YAML", yaml, "", 9 * time.Second},
		{"the environment", empty, "9s", 9 * time.Second},
		{"the environment over YAML", yaml, "12s", 12 * time.Second},
		{"zero", empty, "0", 0},
		{"negative", empty, "-1s", -time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CONFIG_PATH", tc.file)
			t.Setenv("SERVER_WRITE_TIMEOUT", tc.env)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Server.WriteTimeout != tc.want {
				t.Errorf("write timeout = %s, want %s", cfg.Server.WriteTimeout, tc.want)
			}
		})
	}
}
