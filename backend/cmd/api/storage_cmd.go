// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/dbconn"
	"github.com/michielvha/stackweaver/core/envfile"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const storageUsage = "Usage: stackweaver-api storage {verify|recover-state}"

func runStorage(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		_, _ = fmt.Fprintln(stdout, storageUsage)
		return 0
	}
	if len(args) > 0 && args[0] == "recover-state" {
		return runStorageRecover(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "verify" {
		_, _ = fmt.Fprintln(stderr, storageUsage)
		return 2
	}
	flags := flag.NewFlagSet("storage verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var opts verificationOptions
	flags.BoolVar(&opts.deep, "deep", false, "open objects and check their recorded metadata")
	flags.BoolVar(&opts.live, "live", false, "recheck findings while the installation is taking writes")
	flags.StringVar(&opts.scope.WorkspaceID, "workspace", "", "check one workspace by ID")
	flags.BoolVar(&opts.scope.LatestOnly, "latest-only", false, "check current state, unseen state and workspace holds")
	flags.BoolVar(&opts.json, "json", false, "print one JSON report")
	org := flags.String("organization", "", "limit the check to one organization by ID")
	kinds := flags.String("kinds", "", "check only these comma-separated kinds ("+strings.Join(storageverify.Kinds, ", ")+")")
	failOn := flags.String("fail-on", "", "return exit 1 for these comma-separated classes")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "Usage: stackweaver-api storage verify")
		return 2
	}

	if *org != "" {
		id, err := uuid.Parse(*org)
		if err != nil || id == uuid.Nil {
			_, _ = fmt.Fprintln(stderr, "storage verify: --organization requires a valid organization ID")
			return 2
		}
		opts.scope.OrganizationID = id
	}
	for _, selector := range []struct {
		flag, list string
		allowed    []string
		selected   *map[string]bool
	}{
		{"--kinds", *kinds, storageverify.Kinds, &opts.scope.Kinds},
		{"--fail-on", *failOn, verificationClasses, &opts.failOn},
	} {
		if selector.list != "" {
			selections := make(map[string]bool)
			for value := range strings.SplitSeq(selector.list, ",") {
				value = strings.TrimSpace(value)
				if !slices.Contains(selector.allowed, value) {
					_, _ = fmt.Fprintf(stderr, "storage verify: unknown %s value %q\n", selector.flag, value)
					return 2
				}
				selections[value] = true
			}
			*selector.selected = selections
		}
	}

	return withStorage("storage verify", stderr, opts.deep, func(ctx context.Context, db *gorm.DB, store storage.Client, key *crypto.CryptoService) int {
		var sealer storage.Sealer
		if key != nil {
			sealer = key
		}
		exit := runStorageVerification(ctx, db, store, stdout, stderr, sealer, opts)
		if opts.scope.OrganizationID != uuid.Nil && exit != 2 {
			_, _ = fmt.Fprintln(stderr, "storage verify: "+unscopedStateHint+".")
		}
		return exit
	})
}

func withStorage(command string, stderr io.Writer, requireKey bool,
	run func(context.Context, *gorm.DB, storage.Client, *crypto.CryptoService) int,
) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := envfile.LoadGeneratedFromEnvironment(); err != nil {
		_, _ = fmt.Fprintln(stderr, command+": reading the generated environment failed")
		return 2
	}
	var sealer *crypto.CryptoService
	if requireKey || os.Getenv("ENCRYPTION_KEY") != "" || os.Getenv("DEV_INSECURE_KEY") == "1" {
		keys, err := encryptionkey.Build(os.Getenv)
		if err != nil {
			switch {
			case command == "storage verify" && requireKey:
				_, _ = fmt.Fprintln(stderr, command+": deep verification requires the storage encryption key")
			case requireKey:
				_, _ = fmt.Fprintln(stderr, command+": recovery requires the storage encryption key")
			default:
				_, _ = fmt.Fprintln(stderr, command+": the configured storage encryption key is invalid")
			}
			return 2
		}
		sealer = keys.Keyring
	}
	config, _, err := loadConfigFile()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, command+": reading the database configuration failed")
		return 2
	}
	db, err := openStorageDatabase(ctx, config.Database, stderr, 200*time.Millisecond)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, command+":", err)
		return 2
	}
	pool, err := db.DB()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, command+": opening the database pool failed")
		return 2
	}
	defer func() { _ = pool.Close() }()

	// An operator examines damaged storage with these commands: they never create a bucket, and they
	// open storage that holds none of the expected objects.
	storageConfig := objectstore.ConfigFromEnv()
	storageConfig.S3.RequireExistingBucket = true
	attempt, cancel := context.WithTimeout(ctx, storageAttemptTimeout)
	defer cancel()
	store, err := connectStorage(attempt, storageConfig, new(storage.Client))
	if ctx.Err() != nil {
		_, _ = fmt.Fprintln(stderr, command+": stopped before opening storage")
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, command+":", err)
		return 2
	}
	return run(ctx, db, store, sealer)
}

func openStorageDatabase(ctx context.Context, cfg repository.Config, stderr io.Writer, slowThreshold time.Duration) (*gorm.DB, error) {
	connector, err := repository.Connector(cfg)
	if err != nil {
		return nil, errors.New("reading the database connection settings failed")
	}
	db, err := gorm.Open(dbconn.DialectorFor(connector), &gorm.Config{
		DisableAutomaticPing: true,
		Logger: gormlogger.New(log.New(stderr, "", 0), gormlogger.Config{
			LogLevel: gormlogger.Warn, SlowThreshold: slowThreshold, ParameterizedQueries: true,
		}),
	})
	if err != nil {
		return nil, errors.New("opening the database failed")
	}
	pool, err := db.DB()
	if err != nil {
		return nil, errors.New("opening the database pool failed")
	}
	if err := pool.PingContext(ctx); err != nil {
		_ = pool.Close()
		return nil, errors.New("connecting to the database failed")
	}
	return db, nil
}

// openExistingObjectStore opens the configured object store, which must already exist. The first-start
// key proof and the keys commands read what is stored through it.
func openExistingObjectStore(ctx context.Context) (storage.Client, error) {
	cfg := objectstore.ConfigFromEnv()
	cfg.S3.RequireExistingBucket = true
	return objectstore.Open(ctx, cfg)
}
