// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/hex"
	"os/exec"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// keysInstall is a small installation that was written with one key, and the built API beside it.
type keysInstall struct {
	verifyFixture
	bin          string
	environment  []string
	variable     models.Variable
	stateVersion *models.StateVersion
}

func newKeysInstall(t *testing.T, key []byte, conditions bool) *keysInstall {
	t.Helper()
	db, dsn := schematest.StartupDatabase(t)
	ring, err := crypto.NewKeyring(key)
	require.NoError(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}))
	in := &keysInstall{verifyFixture: newVerifyFixtureOnDB(t, db), bin: apiBinary(t)}
	in.sealer = ring
	in.environment = append(schematest.DatabaseEnvironment(dsn), s3Double(t, in.store, conditions)...)
	sealed, err := ring.Encrypt("a variable")
	require.NoError(t, err)
	in.variable = models.Variable{WorkspaceID: in.workspace.ID, Key: "secret", Value: sealed, Sensitive: true, Encrypted: true}
	require.NoError(t, db.Create(&in.variable).Error)
	in.stateVersion = &models.StateVersion{WorkspaceID: in.workspace.ID, Version: 1}
	require.NoError(t, db.Create(in.stateVersion).Error)
	object, err := ring.EncryptAtRest([]byte(`{"version":4}`))
	require.NoError(t, err)
	require.NoError(t, in.store.Put(t.Context(), in.stateVersion.ObjectKey(), object))
	return in
}

// keys runs a keys command with these keys configured, the first one as ENCRYPTION_KEY.
func (in *keysInstall) keys(t *testing.T, configured [][]byte, args ...string) (int, string) {
	t.Helper()
	return keysRun(t, in.bin, in.with(configured), args...)
}

func (in *keysInstall) with(configured [][]byte) []string {
	environment := append([]string{"ENCRYPTION_KEY=" + hex.EncodeToString(configured[0])}, in.environment...)
	if len(configured) > 1 {
		environment = append(environment, "ENCRYPTION_KEY_PREVIOUS="+hex.EncodeToString(configured[1]))
	}
	return environment
}

// starts runs the migrate command, which makes the key check of every start.
func (in *keysInstall) starts(t *testing.T, configured [][]byte) (bool, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), in.bin, "migrate") //nolint:gosec // G204: runs the API this test built
	cmd.Dir = t.TempDir()
	cmd.Env = in.with(configured)
	out, err := cmd.CombinedOutput()
	return err == nil, string(out)
}

func (in *keysInstall) requireKey(t *testing.T, key []byte) {
	t.Helper()
	ring, err := crypto.NewKeyring(key)
	require.NoError(t, err)
	var variable models.Variable
	require.NoError(t, in.db.Take(&variable, "id = ?", in.variable.ID).Error)
	plain, err := ring.Decrypt(variable.Value)
	require.NoError(t, err)
	require.Equal(t, "a variable", plain)
	object, err := in.store.Get(t.Context(), in.stateVersion.ObjectKey())
	require.NoError(t, err)
	opened, err := ring.DecryptAtRest(object, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"version":4}`, string(opened))
}

func promoteKey(t *testing.T, db *gorm.DB, key []byte, age time.Duration) {
	t.Helper()
	require.NoError(t, db.Exec("UPDATE encryption_keys SET active = false, promoted_at = now() - interval '2 days' WHERE active").Error)
	require.NoError(t, db.Exec("UPDATE encryption_keys SET active = true, promoted_at = now() - ? * interval '1 second' WHERE key_id = ?",
		age.Seconds(), crypto.KeyID(key)).Error)
}

// The operator's whole path through the built commands: the new key is configured, becomes the active
// one, everything is sealed again, the old key is retired and leaves the configuration.
func TestKeysRotationThroughTheCommands(t *testing.T) {
	for name, conditions := range map[string]bool{"conditional overwrites": true, "a store that ignores conditions": false} {
		t.Run(name, func(t *testing.T) {
			oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
			both := [][]byte{newKey, oldKey}
			in := newKeysInstall(t, oldKey, conditions)

			started, out := in.starts(t, [][]byte{newKey})
			require.False(t, started, "a start without the old key was accepted")
			require.Contains(t, out, "ENCRYPTION_KEY")
			started, out = in.starts(t, both)
			require.True(t, started, out)

			// Before the promotion the old key is the active one, so the pass keeps to it.
			code, out := in.keys(t, both, "reencrypt")
			require.Zero(t, code, out)
			in.requireKey(t, oldKey)
			code, out = in.keys(t, both, "retire", crypto.KeyID(oldKey))
			require.Equal(t, 1, code)
			require.Contains(t, out, "is the active key")

			promoteKey(t, in.db, newKey, 2*time.Hour)
			now := time.Now().UTC()
			holder := models.EncryptionKeyHolder{
				InstanceID: uuid.New(), Component: "api", KeyIDs: []string{crypto.KeyID(newKey), crypto.KeyID(oldKey)},
				WantedKeyID: crypto.KeyID(newKey), SealingKeyID: crypto.KeyID(newKey), SealingSince: now.Add(-time.Hour), SeenAt: now,
			}
			require.NoError(t, in.db.Create(&holder).Error)
			code, out = in.keys(t, both, "reencrypt")
			if !conditions {
				require.Equal(t, 1, code)
				require.Contains(t, out, "every API and orchestrator is stopped")
				require.NoError(t, in.db.Delete(&holder).Error)
				code, out = in.keys(t, both, "reencrypt")
			}
			require.Zero(t, code, out)
			in.requireKey(t, newKey)

			// The command counts a minute after the pass. The test moves the pass back instead.
			require.NoError(t, in.db.Exec("UPDATE encryption_reencrypt_runs SET finished_at = finished_at - interval '2 minutes'").Error)
			code, out = in.keys(t, both, "retire", crypto.KeyID(oldKey))
			require.Zero(t, code, out)
			started, out = in.starts(t, [][]byte{newKey})
			require.True(t, started, out)
			code, out = in.keys(t, [][]byte{newKey}, "status")
			require.Zero(t, code, out)
			require.Contains(t, out, crypto.KeyID(oldKey)+"  Retired key  0")
		})
	}
}

// A lost key stops the start. The confirmed forget lets the installation start with the key it has.
func TestKeysForgetThroughTheCommand(t *testing.T) {
	lostKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	in := newKeysInstall(t, lostKey, true)
	held := [][]byte{newKey}
	started, _ := in.starts(t, held)
	require.False(t, started)

	code, out := in.keys(t, held, "forget")
	require.Zero(t, code, out)
	require.Contains(t, out, "variables.value "+in.variable.ID)
	require.Contains(t, out, in.stateVersion.ObjectKey())
	in.requireKey(t, lostKey)
	confirmation := regexp.MustCompile(`--accept-data-loss ([0-9a-f]{64})`).FindStringSubmatch(out)
	require.Len(t, confirmation, 2, out)
	code, out = in.keys(t, held, "forget", "--accept-data-loss", "0"+confirmation[1][1:]+"0")
	require.Equal(t, 1, code)
	require.Contains(t, out, "nothing was changed")
	in.requireKey(t, lostKey)

	code, out = in.keys(t, held, "forget", "--accept-data-loss", confirmation[1])
	require.Zero(t, code, out)
	var variable models.Variable
	require.NoError(t, in.db.Take(&variable, "id = ?", in.variable.ID).Error)
	require.Empty(t, variable.Value)
	require.False(t, variable.Encrypted)
	require.True(t, variable.Sensitive)
	started, out = in.starts(t, held)
	require.True(t, started, out)
}
