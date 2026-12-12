// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
)

// TestDatabaseCertificateSettingsFromEnv: the three certificate variables land in the database
// configuration.
func TestDatabaseCertificateSettingsFromEnv(t *testing.T) {
	t.Setenv("DATABASE_SSLROOTCERT", "/certs/ca.crt")
	t.Setenv("DATABASE_SSLCERT", "/certs/tls.crt")
	t.Setenv("DATABASE_SSLKEY", "/certs/tls.key")
	cfg := defaultConfig()
	applyEnvOverrides(&cfg)
	if cfg.Database.SSLRootCert != "/certs/ca.crt" || cfg.Database.SSLCert != "/certs/tls.crt" || cfg.Database.SSLKey != "/certs/tls.key" {
		t.Errorf("database certificate settings = %q, %q, %q", cfg.Database.SSLRootCert, cfg.Database.SSLCert, cfg.Database.SSLKey)
	}
}

// TestMainVerifiesTheDatabaseCertificate: main connects to PostgreSQL with verify-full and the
// configured root. A server certificate from another CA stops it with the certificate verification
// failure before any migration or listen line; with the right CA the server sees main's completed
// handshake.
func TestMainVerifiesTheDatabaseCertificate(t *testing.T) {
	ca1 := tlstest.NewCA(t, "pg-ca-1")
	ca2 := tlstest.NewCA(t, "pg-ca-2")
	dir := t.TempDir()
	srv := tlstest.NewFakePostgres(t, ca1.Server(t, "127.0.0.1").TLS)
	vars := func(root string) map[string]string {
		return map[string]string{ //nolint:gosec // G101: test fixture, not a credential
			"DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": strconv.Itoa(srv.Port()),
			"DATABASE_SSLMODE": "verify-full", "DATABASE_SSLROOTCERT": root,
			"DATABASE_PASSWORD": "SECRET-db-pw",
			// Redis is not contacted before the database.
			"REDIS_HOST": "127.0.0.1", "REDIS_PORT": "1",
		}
	}

	code, out := runAPI(t, t.TempDir(), isolatedEnv(vars(tlstest.WriteFile(t, dir, "ca2.crt", ca2.PEM))))
	if code == 0 {
		t.Fatalf("the API exited 0 against an untrusted server certificate:\n%s", out)
	}
	if !tlstest.CertFailure.MatchString(out) {
		t.Errorf("output does not name the certificate verification failure:\n%s", out)
	}
	for _, line := range []string{"migration", "Server starting"} {
		if strings.Contains(out, line) {
			t.Errorf("output holds a %q line before the database connected:\n%s", line, out)
		}
	}
	if strings.Contains(out, "SECRET") {
		t.Errorf("output holds the database password:\n%s", out)
	}

	_, out = runAPI(t, t.TempDir(), isolatedEnv(vars(tlstest.WriteFile(t, dir, "ca1.crt", ca1.PEM))))
	select {
	case <-srv.Handshakes:
	case <-time.After(10 * time.Second):
		t.Fatalf("the server saw no completed handshake from main:\n%s", out)
	}
}
