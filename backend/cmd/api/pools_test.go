// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"strings"
	"testing"
)

// Half a migration login is refused naming the missing variable, and never read as the single-role setup.
func TestMigrationLoginFromEnv(t *testing.T) {
	for _, tc := range []struct {
		label, user, password string
		missing               string
		want                  migrationLogin
	}{
		{label: "neither"},
		{label: "both", user: "mig", password: "p a'ss", want: migrationLogin{user: "mig", password: "p a'ss"}},
		{label: "no password", user: "mig", missing: envMigrationPassword},
		{label: "no user", password: "secret", missing: envMigrationUser},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got, err := migrationLoginFromEnv(envOf(map[string]string{envMigrationUser: tc.user, envMigrationPassword: tc.password}))
			if tc.missing != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tc.missing+":") || strings.Contains(err.Error(), "secret") {
					t.Fatalf("error = %v, want one naming %s and no value", err, tc.missing)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}
