// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/michielvha/stackweaver/backend/internal/services/keyrotation"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/envfile"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const keysUsage = `Usage: stackweaver-api keys <command>

  status [--plan-outputs]           show the keys, the processes that hold them and what is stored under each;
                                    --plan-outputs also opens every stored plan output, which can take long
  reencrypt [--vcs-legacy-plaintext]
                                    seal every stored value and object again under the active key
  retire <key id>                   mark a key that nothing needs any more
  end-signing-window                refuse the tokens the previous active key signed, at once
  reset-decoy-secret                replace the secret behind the decoy IDs of the login pages
  forget [--accept-data-loss <digest>]
                                    give up the values of a lost key; without a digest it only lists them`

// keysCommand is one parsed keys command.
type keysCommand struct {
	// store says that the command reads stored objects.
	store bool
	// record says that the configured keys must match the key record of a migrated database.
	record bool
	run    func(ctx context.Context, in keysInstallation, stdout io.Writer) error
}

type keysInstallation struct {
	db    *gorm.DB
	ring  *crypto.Keyring
	store storage.Client
}

func (in keysInstallation) rotation(stdout io.Writer) *keyrotation.Rotation {
	return &keyrotation.Rotation{DB: in.db, Ring: in.ring, Store: in.store, Out: stdout}
}

func parseKeysCommand(args []string, stderr io.Writer) (keysCommand, bool) {
	if len(args) == 0 {
		return keysCommand{}, false
	}
	flags := flag.NewFlagSet("keys "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {}
	plaintextTokens, planOutputs, confirmation := false, false, ""
	operands := 0
	var command keysCommand
	switch args[0] {
	case "status":
		flags.BoolVar(&planOutputs, "plan-outputs", false, "")
		command = keysCommand{run: func(ctx context.Context, in keysInstallation, stdout io.Writer) error {
			return keysStatus(ctx, in, stdout, keyrotation.StatusOptions{PlanOutputs: planOutputs})
		}}
	case "end-signing-window":
		command = keysCommand{record: true, run: endSigningWindow}
	case "reset-decoy-secret":
		command = keysCommand{record: true, run: resetDecoySecret}
	case "reencrypt":
		flags.BoolVar(&plaintextTokens, "vcs-legacy-plaintext", false, "")
		command = keysCommand{record: true, store: true, run: func(ctx context.Context, in keysInstallation, stdout io.Writer) error {
			return in.rotation(stdout).Reencrypt(ctx, keyrotation.ReencryptOptions{VCSLegacyPlaintext: plaintextTokens})
		}}
	case "retire":
		operands = 1
		command = keysCommand{record: true, store: true, run: func(ctx context.Context, in keysInstallation, stdout io.Writer) error {
			return in.rotation(stdout).Retire(ctx, flags.Arg(0))
		}}
	case "forget":
		flags.StringVar(&confirmation, "accept-data-loss", "", "")
		command = keysCommand{store: true, run: func(ctx context.Context, in keysInstallation, stdout io.Writer) error {
			return in.rotation(stdout).Forget(ctx, confirmation)
		}}
	default:
		return keysCommand{}, false
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != operands {
		return keysCommand{}, false
	}
	// An empty confirmation must not read as none: a script whose variable was unset would get a
	// dry run where it asked for the change.
	empty := false
	flags.Visit(func(f *flag.Flag) { empty = empty || f.Value.String() == "" })
	return command, !empty
}

func runKeys(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, _ = fmt.Fprintln(stdout, keysUsage)
		return 0
	}
	command, ok := parseKeysCommand(args, stderr)
	if !ok {
		_, _ = fmt.Fprintln(stderr, keysUsage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := runKeysCommand(ctx, command, stdout, stderr); err != nil {
		_, _ = fmt.Fprintln(stderr, "keys "+args[0]+":", err)
		return 1
	}
	return 0
}

func runKeysCommand(ctx context.Context, command keysCommand, stdout, stderr io.Writer) error {
	if err := envfile.LoadGeneratedFromEnvironment(); err != nil {
		return err
	}
	config, _, err := loadConfigFile()
	if err != nil {
		return fmt.Errorf("loading configuration: %w", err)
	}
	keys, err := encryptionkey.Build(os.Getenv)
	if err != nil {
		return err
	}
	for _, notice := range keys.Notices {
		_, _ = fmt.Fprintln(stderr, notice)
	}
	// The commands hold the keys lock on one connection and the migration lock on another.
	if err := checkDatabasePool(config.Database); err != nil {
		return err
	}
	connector, err := repository.Connector(config.Database)
	if err != nil {
		return err
	}
	db, err := repository.OpenDatabaseContext(ctx, config.Database, connector)
	if err != nil {
		return err
	}
	sqlDB, err := db.DB()
	if err != nil {
		return fmt.Errorf("getting the database handle: %w", err)
	}
	defer func() { _ = sqlDB.Close() }()
	// Statements carry ciphertext, so none is logged.
	in := keysInstallation{db: db.Session(&gorm.Session{Logger: logger.Discard}), ring: keys.Keyring}
	if command.record {
		if err := checkKeysInstallation(ctx, in); err != nil {
			return err
		}
	}
	if command.store {
		if in.store, err = openExistingObjectStore(ctx); err != nil {
			return fmt.Errorf("opening the object store: %w", err)
		}
	}
	return command.run(ctx, in, stdout)
}

// checkKeysInstallation refuses a database this release has not migrated and keys that do not match
// its record. It selects the recorded active key for sealing.
func checkKeysInstallation(ctx context.Context, in keysInstallation) error {
	binary, err := schema.BinaryVersion()
	if err != nil {
		return err
	}
	published, inProgress, err := schema.RecordedVersion(ctx, in.db)
	if err != nil {
		return err
	}
	if err := schema.CheckVersion(binary, published, inProgress); err != nil {
		return err
	}
	if published != binary {
		return fmt.Errorf("the database is at schema version %d and this command needs %d: start the API of this release first", published, binary)
	}
	return repository.UseRecordedEncryptionKey(in.db.WithContext(ctx), in.ring)
}

// holdEncryptionKeys checks ring against the key record and registers this command as a holder of
// its keys until release is called, so a rotation counts it like a serving process.
func holdEncryptionKeys(ctx context.Context, db *gorm.DB, ring *crypto.Keyring, component string) (release func(), err error) {
	if err := repository.UseRecordedEncryptionKey(db.WithContext(ctx), ring); err != nil {
		return nil, err
	}
	lease := repository.NewEncryptionKeyLease(db, ring, component)
	if err := lease.Renew(ctx); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lease.Run(ctx, func(string, ...any) {})
	}()
	return func() { cancel(); <-done }, nil
}

func keysStatus(ctx context.Context, in keysInstallation, stdout io.Writer, opts keyrotation.StatusOptions) error {
	var output string
	err := in.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		output, err = keyrotation.Status(ctx, tx, in.ring, opts)
		return err
	}, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	if _, err := io.WriteString(stdout, output); err != nil {
		return fmt.Errorf("writing encryption key status: %w", err)
	}
	return nil
}

func endSigningWindow(ctx context.Context, in keysInstallation, stdout io.Writer) error {
	ended, err := repository.EndSigningWindow(in.db.WithContext(ctx))
	if err != nil {
		return err
	}
	if ended == "" {
		_, err = fmt.Fprintln(stdout, "The signing window is already closed.")
		return err
	}
	_, err = fmt.Fprintf(stdout, "The signing window is closed. Tokens that key %s signed are refused from now on.\n", ended)
	return err
}

var errDecoySecretConfigured = errors.New("STACKWEAVER_DECOY_SECRET is set, and it is used instead of the stored secret. Change that variable on every API")

func resetDecoySecret(ctx context.Context, in keysInstallation, stdout io.Writer) error {
	if os.Getenv("STACKWEAVER_DECOY_SECRET") != "" {
		return errDecoySecretConfigured
	}
	if err := repository.ResetDecoySecret(in.db.WithContext(ctx), in.ring); err != nil {
		return err
	}
	_, err := fmt.Fprintln(stdout, "The decoy secret is replaced. The decoy IDs of the login pages change once, within a minute.")
	return err
}
