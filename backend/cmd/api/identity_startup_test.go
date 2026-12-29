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

// TestIdentityCheckIntervalFromEnv: STACKWEAVER_IDENTITY_CHECK_INTERVAL is a Go duration from one
// minute to one hour, five minutes when unset or empty, and anything else is an error naming the
// variable (#1128, D3, AC-11).
func TestIdentityCheckIntervalFromEnv(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "STACKWEAVER_IDENTITY_CHECK_INTERVAL" {
				return v
			}
			return ""
		}
	}
	for _, v := range []string{"", "  "} {
		if got, err := identityCheckIntervalFromEnv(env(v)); err != nil || got != 5*time.Minute {
			t.Errorf("%q = %s, %v; want 5m", v, got, err)
		}
	}
	for v, want := range map[string]time.Duration{"1m": time.Minute, "2m30s": 150 * time.Second, "1h": time.Hour} {
		if got, err := identityCheckIntervalFromEnv(env(v)); err != nil || got != want {
			t.Errorf("%q = %s, %v; want %s", v, got, err, want)
		}
	}
	for _, v := range []string{"abc", "30s", "-1m", "0s", "2h", "61m"} {
		_, err := identityCheckIntervalFromEnv(env(v))
		if err == nil || !strings.Contains(err.Error(), "STACKWEAVER_IDENTITY_CHECK_INTERVAL") {
			t.Errorf("%q = %v, want an error naming the variable", v, err)
		}
	}
}

// TestIdentityMaxStalenessFromEnv: STACKWEAVER_IDENTITY_MAX_STALENESS is a Go duration of at least
// three check intervals, twelve hours when unset or empty and no limit when 0. Anything else is an
// error naming the variable.
func TestIdentityMaxStalenessFromEnv(t *testing.T) {
	read := func(v string, interval time.Duration) (time.Duration, error) {
		return identityMaxStalenessFromEnv(func(k string) string {
			if k == "STACKWEAVER_IDENTITY_MAX_STALENESS" {
				return v
			}
			return ""
		}, interval)
	}
	for v, want := range map[string]time.Duration{"": 12 * time.Hour, "  ": 12 * time.Hour, "0": 0, "0s": 0, "15m": 15 * time.Minute, "48h": 48 * time.Hour} {
		if got, err := read(v, 5*time.Minute); err != nil || got != want {
			t.Errorf("%q = %s, %v; want %s", v, got, err, want)
		}
	}
	for _, v := range []string{"abc", "-1h", "14m59s", "12"} {
		if _, err := read(v, 5*time.Minute); err == nil || !strings.Contains(err.Error(), "STACKWEAVER_IDENTITY_MAX_STALENESS") {
			t.Errorf("%q = %v, want an error naming the variable", v, err)
		}
	}
	if _, err := read("2h", time.Hour); err == nil {
		t.Error("2h is accepted with an interval of 1h, want at least three intervals")
	}
}

// TestIdentityStartup: without the Zitadel login service token (allowed outside release mode) no
// sweep starts and the API says personal tokens are not checked against Zitadel; with it, the sweep
// starts and the API logs the effective interval (#1128, D3, AC-11, AC-18).
func TestIdentityStartup(t *testing.T) {
	start, line := identityStartup(false, 5*time.Minute, 12*time.Hour)
	if start || !strings.Contains(line, "not checked against Zitadel") || !strings.Contains(line, "ZITADEL_LOGIN_SERVICE_USER_TOKEN") {
		t.Errorf("without a caller: start=%v, %q", start, line)
	}
	for limit, want := range map[time.Duration]string{12 * time.Hour: "refused after 12h0m0s without an answer", 0: "no limit"} {
		start, line = identityStartup(true, 2*time.Minute, limit)
		if !start || !strings.Contains(line, "every 2m0s") || !strings.Contains(line, want) {
			t.Errorf("with a caller and the limit %s: start=%v, %q", limit, start, line)
		}
	}
}

// TestInvalidIdentityIntervalStopsStartup: the API exits non-zero with a message naming the variable
// before it opens the database or listens (#1128, AC-11).
func TestInvalidIdentityIntervalStopsStartup(t *testing.T) {
	bin := apiBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin) //nolint:gosec // G204: runs the binary this test just built
	cmd.Dir = t.TempDir()
	// A database that cannot answer: the run must end on the interval before it is ever dialled.
	cmd.Env = []string{
		"STACKWEAVER_IDENTITY_CHECK_INTERVAL=abc", "SERVER_PORT=0",
		"DATABASE_HOST=192.0.2.1", "DATABASE_PORT=5432", "DATABASE_CONNECT_TIMEOUT=60",
		"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin",
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the API was still running after 30s with an invalid interval: %s", out)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() == 0 {
		t.Fatalf("exit = %v, want non-zero.\noutput: %s", err, out)
	}
	if !strings.Contains(string(out), "STACKWEAVER_IDENTITY_CHECK_INTERVAL") {
		t.Errorf("the exit message does not name the variable:\n%s", out)
	}
	for _, s := range []string{"Database migrations completed", "Server starting", "listening"} {
		if strings.Contains(string(out), s) {
			t.Errorf("the API got as far as %q before refusing the interval:\n%s", s, out)
		}
	}
}
