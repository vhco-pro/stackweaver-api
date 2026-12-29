// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The variables that name a login of its own for the migration (two-role protection).
const (
	envMigrationUser     = "DATABASE_MIGRATION_USER"
	envMigrationPassword = "DATABASE_MIGRATION_PASSWORD" //nolint:gosec // G101: a variable's name, not a credential
)

// migrationLogin is the login the migration runs on. Its zero value means the API's own login, the
// single-role setup.
type migrationLogin struct{ user, password string }

// protection is the audit protection an API started with this migration login has: a start whose checks of
// the two logins fail does not serve.
func (l migrationLogin) protection() handlers.AuditProtectionMode {
	if l == (migrationLogin{}) {
		return handlers.AuditProtectionTriggerOnly
	}
	return handlers.AuditProtectionTwoRole
}

// migrationLoginFromEnv reads the migration login. One of the two variables without the other is an
// error, never the single-role setup: the operator asked for the separation.
func migrationLoginFromEnv(getenv func(string) string) (migrationLogin, error) {
	l := migrationLogin{user: getenv(envMigrationUser), password: getenv(envMigrationPassword)}
	switch {
	case l.user != "" && l.password == "":
		return migrationLogin{}, errors.New(envMigrationPassword + ": required with " + envMigrationUser)
	case l.user == "" && l.password != "":
		return migrationLogin{}, errors.New(envMigrationUser + ": required with " + envMigrationPassword)
	}
	return l, nil
}

// migrateDatabase migrates the database that config names. With a migration login it opens a second pool
// from the same settings, which differs in the login and has the trusted search path, migrates on it and
// closes it before it returns. db is the pool of the API's own login; on an error it is closed as well,
// so a start that fails leaves no session behind.
func migrateDatabase(ctx context.Context, db *gorm.DB, config repository.Config, login migrationLogin, opts schema.Options) (err error) {
	defer func() {
		if err != nil {
			closePool(db)
		}
	}()
	if login == (migrationLogin{}) {
		return schema.Migrate(ctx, db, opts)
	}
	config.User, config.Password, config.SearchPath = login.user, login.password, schema.MigrationPreflightSearchPath
	var migration *gorm.DB
	connector, err := repository.Connector(config)
	if err == nil {
		migration, err = repository.OpenDatabaseContext(ctx, config, connector)
	}
	if err != nil {
		return fmt.Errorf("connecting to the database with %s: %w", envMigrationUser, err)
	}
	defer closePool(migration)
	opts.TwoRole = &schema.TwoRole{MigrationLogin: login.user, Runtime: db}
	return schema.Migrate(ctx, migration, opts)
}

// closePool closes db's connections, logging a failure: nothing uses the pool any more.
func closePool(db *gorm.DB) {
	pool, err := db.DB()
	if err == nil {
		err = pool.Close()
	}
	if err != nil {
		logger.Warnf("Closing a database pool: %v", err)
	}
}
