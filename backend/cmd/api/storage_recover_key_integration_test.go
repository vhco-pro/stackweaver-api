// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"encoding/hex"
	"os/exec"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/schema/schematest"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

// In the middle of a rotation ENCRYPTION_KEY already names the new key while the processes still
// seal with the old one, and a process without the new key can be running. What a recovery writes
// must be readable for that process.
func TestStorageRecoverSealsWithTheRecordedActiveKey(t *testing.T) {
	bin := apiBinary(t)
	db, dsn := schematest.StartupDatabase(t)
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	old, err := crypto.NewKeyring(oldKey)
	require.NoError(t, err)
	require.NoError(t, schema.Migrate(t.Context(), db, schema.Options{StateCrypto: old}))
	f := newVerifyFixtureOnDB(t, db)
	f.sealer = old
	now := time.Now().UTC()
	require.NoError(t, db.Create(&models.EncryptionKeyHolder{
		InstanceID: uuid.New(), Component: "api", KeyIDs: []string{crypto.KeyID(oldKey)}, WantedKeyID: crypto.KeyID(oldKey),
		SealingKeyID: crypto.KeyID(oldKey), SealingSince: now, SeenAt: now,
	}).Error)
	raw := []byte(`{"version":4,"serial":3,"lineage":"rotation","outputs":{"token":{"value":"hunter2","type":"string","sensitive":true}},"resources":[]}`)
	staged := f.putUnboundState(t, raw)

	run := func(environment ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), bin, "storage", "recover-state", "--workspace", f.workspace.ID, "--apply", //nolint:gosec // G204: runs the API this test built
			"--object", staged.Key(), "--expect-current", "none", "--operator", "rotation test", "--allow-divergent")
		cmd.Dir = t.TempDir()
		cmd.Env = append(append(schematest.DatabaseEnvironment(dsn), s3Double(t, f.store, true)...), environment...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run("ENCRYPTION_KEY=" + hex.EncodeToString(newKey))
	require.Error(t, err, "a recovery without the active key was accepted")
	require.Contains(t, out, "ENCRYPTION_KEY")

	out, err = run("ENCRYPTION_KEY="+hex.EncodeToString(newKey), "ENCRYPTION_KEY_PREVIOUS="+hex.EncodeToString(oldKey))
	require.NoError(t, err, out)
	var version models.StateVersion
	require.NoError(t, db.Take(&version, "workspace_id = ?", f.workspace.ID).Error)
	stored, err := f.store.Get(t.Context(), version.ObjectKey())
	require.NoError(t, err)
	id, _ := crypto.SealedKeyID(string(stored))
	require.Equal(t, crypto.KeyID(oldKey), id)
	var holders int64
	require.NoError(t, db.Model(&models.EncryptionKeyHolder{}).Where("component = ?", "storage recover-state").Count(&holders).Error)
	require.EqualValues(t, 1, holders)
}
