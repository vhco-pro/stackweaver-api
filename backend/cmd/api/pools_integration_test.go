// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// twoRoleConfig is the API's database configuration for a fixture database, with the runtime login, and
// the migration login beside it.
func twoRoleConfig(t *testing.T, f *audittest.Fixture, name string) (repository.Config, migrationLogin) {
	t.Helper()
	credentials := func(r audittest.Role) (u *url.URL, user, password string) {
		dsn, err := f.DSN(name, r)
		if err != nil {
			t.Fatal(err)
		}
		if u, err = url.Parse(dsn); err != nil {
			t.Fatal(err)
		}
		password, _ = u.User.Password()
		return u, u.User.Username(), password
	}
	u, user, password := credentials(audittest.App)
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	_, migrationUser, migrationPassword := credentials(audittest.Migration)
	return repository.Config{Host: u.Hostname(), Port: port, User: user, Password: password, DBName: name, SSLMode: "disable", MaxOpenConns: 5, MaxIdleConns: 5},
		migrationLogin{user: migrationUser, password: migrationPassword}
}

// TestMigrateDatabaseClosesItsPools proves AC-11's cleanup and AC-07's closed migration pool: whatever
// ends a start, no session of either login stays, and a successful one leaves only the runtime pool.
func TestMigrateDatabaseClosesItsPools(t *testing.T) {
	t.Setenv("DEV_INSECURE_KEY", "1")
	for _, tc := range []struct {
		label  string
		change func(t *testing.T, admin *gorm.DB, name string, login *migrationLogin)
		ok     bool
	}{
		{"a migration that succeeds", nil, true},
		{"a second pool that does not open", func(_ *testing.T, _ *gorm.DB, _ string, login *migrationLogin) { login.password = "wrong" }, false},
		{"a refusal before the migration", func(t *testing.T, admin *gorm.DB, name string, _ *migrationLogin) {
			if err := admin.Exec(`GRANT CREATE ON SCHEMA public TO "` + name + `_other"`).Error; err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			f := audittest.New(t)
			name := f.TwoRoleDatabase(false)
			admin, err := f.Open(name, audittest.Superuser)
			if err != nil {
				t.Fatal(err)
			}
			config, login := twoRoleConfig(t, f, name)
			if tc.change != nil {
				tc.change(t, admin, name, &login)
			}
			db, err := repository.NewDatabase(config)
			if err != nil {
				t.Fatal(err)
			}
			err = migrateDatabase(t.Context(), db, config, login, schema.Options{})
			if (err == nil) != tc.ok {
				t.Fatalf("migrateDatabase = %v", err)
			}
			sessions := func(user string) (n int64) {
				t.Helper()
				if err := admin.Raw(`SELECT count(*) FROM pg_stat_activity WHERE usename = ?`, user).Scan(&n).Error; err != nil {
					t.Fatal(err)
				}
				return n
			}
			// A closed connection leaves the server's list a moment later.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) && (sessions(login.user) > 0 || !tc.ok && sessions(config.User) > 0) {
				time.Sleep(20 * time.Millisecond)
			}
			if n := sessions(login.user); n != 0 {
				t.Errorf("%d sessions of the migration login are open", n)
			}
			if !tc.ok {
				if n := sessions(config.User); n != 0 {
					t.Errorf("%d sessions of the runtime login are open after a failed start", n)
				}
				return
			}
			defer closePool(db)
			var organizations int64
			if err := db.Raw(`SELECT count(*) FROM organizations`).Scan(&organizations).Error; err != nil {
				t.Errorf("the runtime pool after the migration: %v", err)
			}
		})
	}
}
