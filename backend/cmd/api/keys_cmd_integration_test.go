// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/crypto/testdata/legacy"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestKeysStatusReportsKeyStatesAndStoredValues(t *testing.T) {
	bin := apiBinary(t)
	db, dsn := schematest.StartupDatabase(t)
	active := bytes.Repeat([]byte{1}, 32)
	held := make([]byte, 32)
	retired := bytes.Repeat([]byte{2}, 32)
	forgotten := bytes.Repeat([]byte{3}, 32)
	ring, err := crypto.NewKeyring(active, held, retired, forgotten)
	require.NoError(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}))

	activeID, heldID := crypto.KeyID(active), crypto.KeyID(held)
	retiredID, forgottenID := crypto.KeyID(retired), crypto.KeyID(forgotten)
	now := time.Now().UTC()
	require.NoError(t, db.Model(&models.EncryptionKey{}).Where("key_id = ?", heldID).
		Update("promoted_at", now.Add(-time.Hour)).Error)
	require.NoError(t, db.Model(&models.EncryptionKey{}).Where("key_id = ?", retiredID).Update("retired_at", now).Error)
	require.NoError(t, db.Model(&models.EncryptionKey{}).Where("key_id = ?", forgottenID).Update("forgotten_at", now).Error)
	current := models.EncryptionKeyHolder{
		InstanceID: uuid.New(), Component: "api", KeyIDs: []string{activeID, heldID},
		WantedKeyID: activeID, SealingKeyID: activeID, SealingSince: now, SeenAt: now,
	}
	require.NoError(t, db.Create(&current).Error)
	stale := current
	stale.InstanceID = uuid.New()
	stale.SeenAt = now.Add(-2 * time.Minute)
	require.NoError(t, db.Create(&stale).Error)

	org := models.Organization{Name: "key-status-proof"}
	require.NoError(t, db.Create(&org).Error)
	sealed, err := ring.Encrypt("credential fixture")
	require.NoError(t, err)
	require.NoError(t, db.Create(&models.AnsibleCredential{
		OrganizationID: org.ID, Name: "fixture", Type: models.CredentialTypeMachineSSH, Password: sealed,
	}).Error)
	legacyToken := legacy.Values(t)["vcs_connections.refresh_token"].Ciphertext
	const ambiguousToken = "unclassified VCS token"
	connection := models.VCSConnection{
		OrganizationID: org.ID, Provider: models.VCSProviderAzureDevOps, AccountName: "fixture",
		AccessToken: ambiguousToken, RefreshToken: legacyToken,
	}
	require.NoError(t, db.Create(&connection).Error)

	cmd := exec.CommandContext(t.Context(), bin, "keys", "status") //nolint:gosec // G204: runs the API this test built
	cmd.Dir = t.TempDir()
	cmd.Env = append(schematest.DatabaseEnvironment(dsn), "ENCRYPTION_KEY="+hex.EncodeToString(active),
		"DEV_INSECURE_KEY=1", "ANSIBLE_ENCRYPTION_KEY=fixture", "REDIS_STARTUP_WAIT=invalid")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	for _, expected := range []string{
		activeID + "  Active key  2",
		heldID + "  Held key  0",
		retiredID + "  Retired key  0",
		forgottenID + "  Forgotten key  0",
		"Signing window open for " + heldID,
		"Legacy values in columns: 1", "Damaged envelopes in columns: 0",
		fmt.Sprintf("Ambiguous VCS token: vcs_connections.access_token %s", connection.ID),
		"No re-encryption pass yet",
		current.InstanceID.String(),
	} {
		require.Contains(t, string(output), expected)
	}
	for _, secret := range []string{sealed, legacyToken, ambiguousToken, hex.EncodeToString(active), stale.InstanceID.String()} {
		if strings.Contains(string(output), secret) {
			t.Fatal("status disclosed a secret or listed an expired holder")
		}
	}
}

// keysRun runs a keys command of the built API against a private database.
func keysRun(t *testing.T, bin string, environment []string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, append([]string{"keys"}, args...)...) //nolint:gosec // G204: runs the API this test built
	cmd.Dir = t.TempDir()
	cmd.Env = environment
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(out)
	}
	require.NoError(t, err)
	return 0, string(out)
}

func TestKeysEndSigningWindowAndResetDecoySecret(t *testing.T) {
	bin := apiBinary(t)
	db, dsn := schematest.StartupDatabase(t)
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	ring, err := crypto.NewKeyring(oldKey, newKey)
	require.NoError(t, err)
	environment := append(schematest.DatabaseEnvironment(dsn),
		"ENCRYPTION_KEY="+hex.EncodeToString(newKey), "ENCRYPTION_KEY_PREVIOUS="+hex.EncodeToString(oldKey))

	code, out := keysRun(t, bin, environment, "end-signing-window")
	require.Equal(t, 1, code)
	require.Contains(t, out, "start the API of this release first")

	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}))
	// The rotation is under way: a process wants the new key and the old one still signs. The first
	// registration put the active key last, so the new key is moved after it.
	require.NoError(t, db.Exec("UPDATE encryption_keys SET seq = seq + 10 WHERE key_id = ?", crypto.KeyID(newKey)).Error)
	now := time.Now().UTC()
	holder := models.EncryptionKeyHolder{
		InstanceID: uuid.New(), Component: "api", KeyIDs: []string{crypto.KeyID(oldKey), crypto.KeyID(newKey)},
		WantedKeyID: crypto.KeyID(newKey), SealingKeyID: crypto.KeyID(oldKey), SealingSince: now, SeenAt: now,
	}
	require.NoError(t, db.Create(&holder).Error)
	code, out = keysRun(t, bin, environment, "end-signing-window")
	require.Equal(t, 1, code)
	require.Contains(t, out, "the new key is not the active key yet")

	require.NoError(t, db.Exec("UPDATE encryption_keys SET active = false, promoted_at = now() - interval '1 day' WHERE active").Error)
	require.NoError(t, db.Exec("UPDATE encryption_keys SET active = true, promoted_at = now() WHERE key_id = ?", crypto.KeyID(newKey)).Error)
	code, out = keysRun(t, bin, environment, "status")
	require.Zero(t, code, out)
	require.Contains(t, out, "Signing window open for "+crypto.KeyID(oldKey))
	code, out = keysRun(t, bin, environment, "end-signing-window")
	require.Zero(t, code, out)
	require.Contains(t, out, "Tokens that key "+crypto.KeyID(oldKey)+" signed are refused from now on")
	code, out = keysRun(t, bin, environment, "status", "--plan-outputs")
	require.Zero(t, code, out)
	require.Contains(t, out, "Signing window closed")
	require.NotContains(t, out, "Plan outputs are counted and not opened here")
	_, out = keysRun(t, bin, environment, "end-signing-window")
	require.Contains(t, out, "already closed")

	secret := func() (value string) {
		t.Helper()
		require.NoError(t, db.Raw("SELECT value FROM platform_secrets").Scan(&value).Error)
		return value
	}
	before := secret()
	code, out = keysRun(t, bin, append(environment, "STACKWEAVER_DECOY_SECRET=configured"), "reset-decoy-secret")
	require.Equal(t, 1, code)
	require.Contains(t, out, "STACKWEAVER_DECOY_SECRET is set")
	require.Equal(t, before, secret())
	code, out = keysRun(t, bin, environment, "reset-decoy-secret")
	require.Zero(t, code, out)
	require.NotEqual(t, before, secret())
	require.NoError(t, ring.SetSealingKey(crypto.KeyID(newKey)))
	require.True(t, ring.UnderSealingKey(secret()))
}

// A command holds the keys lock on one connection and the migration lock on another, so a pool of
// one would stop it for good.
func TestKeysRefuseAPoolOfOneConnection(t *testing.T) {
	bin := apiBinary(t)
	db, dsn := schematest.StartupDatabase(t)
	key := bytes.Repeat([]byte{1}, 32)
	ring, err := crypto.NewKeyring(key)
	require.NoError(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: ring}))
	environment := append(schematest.DatabaseEnvironment(dsn), "ENCRYPTION_KEY="+hex.EncodeToString(key), "DATABASE_MAX_OPEN_CONNS=1")
	code, out := keysRun(t, bin, environment, "status")
	require.Equal(t, 1, code, out)
	require.Contains(t, out, "DATABASE_MAX_OPEN_CONNS")
}

func TestKeysUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"unknown"},
		{"status", "extra"},
		{"retire"},
		{"retire", "a", "b"},
		{"reencrypt", "--unknown"},
		{"forget", "--accept-data-loss"},
		{"forget", "--accept-data-loss", ""},
		{"forget", "digest"},
	} {
		var stdout, stderr bytes.Buffer
		require.Equal(t, 2, runKeys(args, &stdout, &stderr), args)
		require.Contains(t, stderr.String(), "Usage: stackweaver-api keys", args)
	}
	var stdout, stderr bytes.Buffer
	require.Zero(t, runKeys([]string{"--help"}, &stdout, &stderr))
	require.Contains(t, stdout.String(), "end-signing-window")
}
