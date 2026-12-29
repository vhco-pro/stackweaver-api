// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// auditPrivileges lists every audit table's and function's owner and grants, with the database's name
// taken out of the logins, so two databases compare.
func auditPrivileges(t *testing.T, db *gorm.DB, database string) string {
	t.Helper()
	var out string
	if err := db.Raw(`SELECT string_agg(line, E'\n' ORDER BY line) FROM (
			SELECT relname || ' ' || pg_get_userbyid(relowner) || ' ' || coalesce(relacl::text, '') AS line FROM pg_class WHERE relname IN ('audit_logs', 'audit_chain_heads', 'audit_schema_version', 'runs', 'schema_version')
			UNION ALL SELECT proname || ' ' || pg_get_userbyid(proowner) || ' ' || coalesce(proacl::text, '') FROM pg_proc WHERE proname LIKE 'audit\_%'
			UNION ALL SELECT 'default ' || defaclobjtype::text || ' ' || defaclacl::text FROM pg_default_acl) o`).Scan(&out).Error; err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(out, database, "db")
}

// TestMigrateCommandTwoRole proves AC-11's migrate cases: with both logins it leaves what a start leaves,
// and with the runtime login alone it refuses a two-role database before it changes anything.
func TestMigrateCommandTwoRole(t *testing.T) {
	t.Setenv("DEV_INSECURE_KEY", "1")
	f := audittest.New(t)
	open := func(name string) *gorm.DB {
		t.Helper()
		db, err := f.Open(name, audittest.Superuser)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	migrate := func(name string, login migrationLogin) (int, string) {
		t.Helper()
		dsn, err := f.DSN(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		setDatabaseEnv(t, dsn)
		t.Setenv(envMigrationUser, login.user)
		t.Setenv(envMigrationPassword, login.password)
		var stderr strings.Builder
		code := runMigrate(nil, &stderr)
		return code, stderr.String()
	}

	started := f.TwoRoleDatabase(false)
	config, login := twoRoleConfig(t, f, started)
	runtime, err := repository.NewDatabase(config)
	if err != nil {
		t.Fatal(err)
	}
	defer closePool(runtime)
	if err := migrateDatabase(t.Context(), runtime, config, login, schema.Options{}); err != nil {
		t.Fatal(err)
	}

	commanded := f.TwoRoleDatabase(false)
	commandedConfig, commandedLogin := twoRoleConfig(t, f, commanded)
	if code, stderr := migrate(commanded, commandedLogin); code != 0 {
		t.Fatalf("migrate with both logins exited %d: %s", code, stderr)
	}
	db := open(commanded)
	if got, want := catalogSnapshot(t, db), catalogSnapshot(t, open(started)); !sameTables(got, want) {
		t.Errorf("the command left\n%s\nand a start\n%s", got, want)
	}
	if got, want := auditPrivileges(t, db, commanded), auditPrivileges(t, open(started), started); got != want {
		t.Errorf("the command left the privileges\n%s\nand a start\n%s", got, want)
	}

	if err := db.Exec(`DROP TABLE cache_entries CASCADE`).Error; err != nil {
		t.Fatal(err)
	}
	before, privileges := catalogSnapshot(t, db), auditPrivileges(t, db, commanded)
	code, stderr := migrate(commanded, migrationLogin{})
	if code != 1 {
		t.Fatalf("migrate with the runtime login alone exited %d: %s", code, stderr)
	}
	for _, want := range []string{commandedConfig.User, commandedLogin.user, envMigrationUser, envMigrationPassword} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the refusal does not name %s: %s", want, stderr)
		}
	}
	if after := catalogSnapshot(t, db); after != before {
		t.Errorf("the refused run changed the database:\nbefore %s\nafter  %s", before, after)
	}
	if after := auditPrivileges(t, db, commanded); after != privileges {
		t.Errorf("the refused run changed privileges:\nbefore %s\nafter  %s", privileges, after)
	}
}

// sameTables compares two catalog snapshots without their version rows, which hold times.
func sameTables(a, b string) bool {
	a, _, _ = strings.Cut(a, " | ")
	b, _, _ = strings.Cut(b, " | ")
	return a == b
}
