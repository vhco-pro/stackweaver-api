// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStartupRefusesInvalidGroupOrganizations(t *testing.T) {
	const badEntry = "idp-one=organization-name"
	bin := apiBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin) //nolint:gosec // G204: runs the API binary built for this test
	cmd.Dir = t.TempDir()
	// The Redis setting stops an API that ignores the group setting before any connection.
	cmd.Env = []string{"OIDC_GROUP_ORGANIZATIONS=" + badEntry, "REDIS_TLS=invalid"}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 ||
		!strings.Contains(string(out), "OIDC_GROUP_ORGANIZATIONS") || !strings.Contains(string(out), badEntry) ||
		strings.Contains(string(out), "REDIS_TLS") {
		t.Fatalf("startup = %v, %s. Want exit 1 naming OIDC_GROUP_ORGANIZATIONS and %q before Redis setup", err, out, badEntry)
	}
}
