// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/envfile"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// runMigrate is `stackweaver-api migrate [--skip-unversioned]`: it migrates the database exactly as
// the server's start does and exits, 0 on success and 1 with the error on stderr. It starts no server,
// worker or goroutine. With --skip-unversioned a database without a recorded schema version is left
// untouched and the command exits 0: the chart's pre-upgrade Job sets it, because the first upgrade
// onto the version gate runs through the API's own start under Recreate.
func runMigrate(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	skipUnversioned := fs.Bool("skip-unversioned", false, "leave a database without a recorded schema version untouched")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := migrateCommand(*skipUnversioned); err != nil {
		_, _ = fmt.Fprintln(stderr, "migrate:", err)
		if errors.Is(err, schema.ErrSkippedUnversioned) {
			return 0
		}
		return 1
	}
	return 0
}

func migrateCommand(skipUnversioned bool) error {
	if err := envfile.LoadGeneratedFromEnvironment(); err != nil {
		return err
	}
	logger.Init(os.Getenv("LOG_LEVEL"))
	if err := checkDeploymentGalaxyServers(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	config, _, err := loadConfigFile()
	if err != nil {
		return fmt.Errorf("loading configuration: %w", err)
	}
	// The migration holds one connection for its lock and the audit step takes another, so the pool
	// rule the server start applies holds here too, checked before anything is opened.
	if err := checkDatabasePool(config.Database); err != nil {
		return err
	}
	// The audit schema is process-wide and fixed by its first read, so it is set before any query,
	// as the server's start does.
	if err := configureAuditSchema(config.Database); err != nil {
		return err
	}
	login, err := migrationLoginFromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("reading the migration login: %w", err)
	}
	db, err := repository.NewDatabase(config.Database)
	if err != nil {
		return fmt.Errorf("connecting to the database: %w", err)
	}
	if sqlDB, err := db.DB(); err == nil {
		defer func() { _ = sqlDB.Close() }()
	}
	if err := checkPostgresVersion(func() (string, error) {
		var v string
		err := db.WithContext(ctx).Raw("SHOW server_version_num").Scan(&v).Error
		return v, err
	}); err != nil {
		return err
	}
	if login == (migrationLogin{}) {
		if err := refuseMissingMigrationLogin(ctx, db); err != nil {
			return err
		}
	}
	planSealer, err := crypto.NewCryptoService(encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")))
	if err != nil {
		return fmt.Errorf("setting up encryption at rest of plan output: %w", err)
	}
	models.SetPlanOutputSealer(planSealer)
	// The command may run while the previous release's API still serves (the chart's migration Job
	// does), so it leaves the audit table's one-time rename to the API's own start.
	return migrateDatabase(ctx, db, config.Database, login, schema.Options{SkipUnversioned: skipUnversioned, RefuseAuditLegacyRename: true, StateCrypto: stateCryptoFromEnv()})
}

// refuseMissingMigrationLogin refuses a database whose audit trail belongs to another login than the one db
// signs in as, which is what two-role protection leaves: this login could not finish the migration, so it
// does not start it.
func refuseMissingMigrationLogin(ctx context.Context, db *gorm.DB) error {
	var is struct{ Login, Owner string }
	if err := db.WithContext(ctx).Raw(`SELECT session_user::text AS login, coalesce((SELECT pg_get_userbyid(c.relowner)::text
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ? AND c.relname = 'audit_logs'), '') AS owner`,
		models.AuditSchema()).Scan(&is).Error; err != nil {
		return fmt.Errorf("reading the owner of the audit trail: %w", err)
	}
	if is.Owner != "" && is.Owner != is.Login {
		return fmt.Errorf("the audit trail belongs to the login %s, not to %s: set %s and %s to migrate this database",
			is.Owner, is.Login, envMigrationUser, envMigrationPassword)
	}
	return nil
}

// stateCryptoFromEnv encrypts sensitive outputs while legacy state history is materialized, under
// ENCRYPTION_KEY; without a usable key they stay in plaintext, as before.
func stateCryptoFromEnv() *crypto.CryptoService {
	key := encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY"))
	if len(key) == 0 {
		return nil
	}
	svc, err := crypto.NewCryptoService(key)
	if err != nil {
		return nil
	}
	return svc
}

// ansibleCryptoFromEnv is the crypto service of the Ansible engine's stored values, with the key
// every reader of them resolves (encryptionkey.AnsibleKey), or nil without a usable key. The API's
// own start seals stored notification channel configurations with it; the migrate command, which
// may run while the previous release's API still serves, does not.
func ansibleCryptoFromEnv() *crypto.CryptoService {
	key := encryptionkey.Resolve(encryptionkey.AnsibleKey(os.Getenv))
	if len(key) == 0 {
		return nil
	}
	svc, err := crypto.NewCryptoService(key)
	if err != nil {
		return nil
	}
	return svc
}

// checkDeploymentGalaxyServers reports operator-approved HTTP settings without logging credentials.
func checkDeploymentGalaxyServers() error {
	insecure, err := settings.CheckGalaxyServers(os.Getenv)
	if err != nil {
		return err
	}
	for _, name := range insecure {
		logger.Warnf("Galaxy server %q sends its token over HTTP because %s is enabled", name, settings.EnvGalaxyAllowInsecureHTTP)
	}
	return nil
}
