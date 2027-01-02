// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/auth"
)

// browserAuthRequired are the settings browser sign-in cannot work without: the confidential BFF
// client the API completes sign-in with, and the login service account's token, which the login
// UI and the session liveness checks use.
var browserAuthRequired = []string{
	"ZITADEL_BFF_CLIENT_ID",
	"ZITADEL_BFF_CLIENT_SECRET",
	"ZITADEL_LOGIN_SERVICE_USER_TOKEN",
}

// checkBrowserAuthConfig validates the configuration browser sign-in needs. In release mode a
// missing required setting is an error, so a misconfigured production API refuses to start
// rather than serving a sign-in that cannot complete. In any mode a plain-http
// STACKWEAVER_APP_URL on a host other than localhost is a warning: the session cookie is
// __Host- prefixed and therefore Secure, so browsers drop it over plain HTTP there.
func checkBrowserAuthConfig(getenv func(string) string, production bool) (warnings []string, err error) {
	if production {
		var missing []string
		for _, key := range browserAuthRequired {
			if getenv(key) == "" {
				missing = append(missing, key)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("browser sign-in needs %s; zitadel-init writes them for the bundled Zitadel", strings.Join(missing, ", "))
		}
	}

	if appURL := getenv("STACKWEAVER_APP_URL"); appURL != "" {
		if u, perr := url.Parse(appURL); perr == nil && u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
			warnings = append(warnings, fmt.Sprintf(
				"STACKWEAVER_APP_URL is plain http on %q: browser sign-in needs HTTPS (or localhost), because the session cookie is Secure; put TLS in front of Stackweaver", u.Hostname()))
		}
	}
	return warnings, nil
}

// isLoopbackHost reports whether host is localhost or a loopback address, which browsers treat as
// a secure context even over plain HTTP.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// sessionLimitsFromEnv reads the browser-session lifetimes: STACKWEAVER_SESSION_IDLE_TIMEOUT,
// STACKWEAVER_SESSION_MAX_LIFETIME and STACKWEAVER_SESSION_LIVENESS_INTERVAL, Go durations such as
// "1h" or "15m". An unset one takes its default (auth.DefaultSessionLimits); one that is not a
// positive duration is an error, so a typo cannot quietly change how long sessions last.
func sessionLimitsFromEnv(getenv func(string) string) (auth.SessionLimits, error) {
	limits := auth.DefaultSessionLimits
	for _, setting := range []struct {
		key  string
		into *time.Duration
	}{
		{"STACKWEAVER_SESSION_IDLE_TIMEOUT", &limits.Idle},
		{"STACKWEAVER_SESSION_MAX_LIFETIME", &limits.Absolute},
		{"STACKWEAVER_SESSION_LIVENESS_INTERVAL", &limits.Liveness},
	} {
		raw := strings.TrimSpace(getenv(setting.key))
		if raw == "" {
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return auth.SessionLimits{}, fmt.Errorf("%s=%q is not a positive duration such as 1h or 15m", setting.key, raw)
		}
		*setting.into = d
	}
	return limits, nil
}

// Identity check interval bounds (#1128, D3).
const (
	defaultIdentityCheckInterval = 5 * time.Minute
	minIdentityCheckInterval     = time.Minute
	maxIdentityCheckInterval     = time.Hour
)

// identityCheckIntervalFromEnv reads STACKWEAVER_IDENTITY_CHECK_INTERVAL, the Go duration between
// identity sweeps: five minutes when unset or empty, and from one minute to one hour. Anything else is
// an error, so a typo cannot quietly change how long a deactivated user's tokens keep working.
func identityCheckIntervalFromEnv(getenv func(string) string) (time.Duration, error) {
	const key = "STACKWEAVER_IDENTITY_CHECK_INTERVAL"
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return defaultIdentityCheckInterval, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minIdentityCheckInterval || d > maxIdentityCheckInterval {
		return 0, fmt.Errorf("%s=%q is not a duration from %s to %s, such as 5m", key, raw, "1m", "1h")
	}
	return d, nil
}

// defaultIdentityMaxStaleness is how long personal tokens keep working while Zitadel gives no answer
// about their owner.
const defaultIdentityMaxStaleness = 12 * time.Hour

// identityMaxStalenessFromEnv reads STACKWEAVER_IDENTITY_MAX_STALENESS, the Go duration after which a
// personal token is refused while Zitadel gives no answer about its owner: twelve hours when unset or
// empty, and no limit when 0. It is at least three check intervals, so one missed read refuses nobody.
func identityMaxStalenessFromEnv(getenv func(string) string, interval time.Duration) (time.Duration, error) {
	const key = "STACKWEAVER_IDENTITY_MAX_STALENESS"
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return defaultIdentityMaxStaleness, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d != 0 && d < 3*interval {
		return 0, fmt.Errorf("%s=%q is neither 0 nor a duration of at least %s (three identity check intervals), such as 12h", key, raw, 3*interval)
	}
	return d, nil
}

// identityCheckSettings reads how often personal tokens' owners are checked and how long a check may
// stay without an answer.
func identityCheckSettings(getenv func(string) string) (interval, maxStaleness time.Duration, err error) {
	if interval, err = identityCheckIntervalFromEnv(getenv); err != nil {
		return 0, 0, err
	}
	maxStaleness, err = identityMaxStalenessFromEnv(getenv, interval)
	return interval, maxStaleness, err
}

// identityStartup reports whether the identity sweep starts and what the API logs about it: the sweep
// needs the Zitadel caller, which exists only when the login service token is set; without it
// (allowed outside release mode) stored states are still enforced (#1128, D3).
func identityStartup(callerConfigured bool, interval, maxStaleness time.Duration) (bool, string) {
	if !callerConfigured {
		return false, "Identity checks: personal API tokens are not checked against Zitadel, because ZITADEL_LOGIN_SERVICE_USER_TOKEN is not set; " +
			"users already recorded as deactivated stay refused"
	}
	limit := "with no limit on how long Zitadel may give no answer"
	if maxStaleness > 0 {
		limit = fmt.Sprintf("and refused after %s without an answer", maxStaleness)
	}
	return true, fmt.Sprintf("Identity checks: personal API tokens are checked against Zitadel every %s, %s", interval, limit)
}

// shutdownWithIdentity stops the identity sweep through stopIdentity concurrently with rest, the other
// background services and the HTTP drain, and returns rest's error only once stopIdentity has
// returned, so a failed drain that ends the process cannot cut short a recording the sweep admitted
// (#1128, D3 Shutdown). stopIdentity is nil when no sweep runs.
func shutdownWithIdentity(stopIdentity func(), rest func() error) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if stopIdentity != nil {
			stopIdentity()
		}
	}()
	err := rest()
	<-done
	return err
}
