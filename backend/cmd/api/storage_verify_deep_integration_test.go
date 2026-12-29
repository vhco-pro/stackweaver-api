// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
)

func TestStorageVerifyDeep(t *testing.T) {
	f := newVerifyFixture(t)
	f.seedRunArtifacts(t, models.RunStatusApplied, "history", 0)
	f.seedPlaybook(t)
	f.seedRegistry(t)
	f.seedCache(t)

	const secret = "restore-fixture-plaintext"
	const original = `{"version":4,"serial":2,"lineage":"same","secret":"` + secret + `","resources":[]}`
	current := f.saveState(t, 1)
	// Model a historical version whose writer recorded serial and lineage but no digest.
	legacy := &models.StateVersion{WorkspaceID: f.workspace.ID, Version: current.Version + 1, Serial: new(2), Lineage: "same"}
	require.NoError(t, f.db.Create(legacy).Error)
	t.Cleanup(func() {
		require.NoError(t, f.db.Where("id = ?", legacy.ID).Delete(&models.StateVersion{}).Error)
		require.NoError(t, f.db.Where("state_version_id = ?", legacy.ID).Delete(&models.StateObjectDisposal{}).Error)
	})
	require.NoError(t, f.states.PutStateObject(t.Context(), f.workspace.ID, legacy.Version, []byte(original)))

	run := func(t *testing.T) (int, string, string) {
		t.Helper()
		var out, diagnostics bytes.Buffer
		code := verifyStorage(t.Context(), f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, false)
		require.NotContains(t, out.String()+diagnostics.String(), secret)
		return code, out.String(), diagnostics.String()
	}
	exit, out, errOut := run(t)
	require.Equal(t, 0, exit, "%s\n%s", out, errOut)
	require.Contains(t, out, "history: 0\n")
	require.Empty(t, errOut)

	for _, test := range []struct {
		reason string
		row    *models.StateVersion
		write  func(t *testing.T)
	}{
		{"digest", current, func(t *testing.T) {
			body, err := f.states.ReadVersionObject(t.Context(), current.ID)
			require.NoError(t, err)
			f.putSealed(t, current.ObjectKey(), []byte(strings.Replace(string(body), "restore-fixture", "content-alters!", 1)))
		}},
		{"size", current, func(t *testing.T) { f.putSealed(t, current.ObjectKey(), []byte(original)) }},
		{"serial", legacy, func(t *testing.T) {
			f.putSealed(t, legacy.ObjectKey(), []byte(strings.Replace(original, `"serial":2`, `"serial":3`, 1)))
		}},
		{"lineage", legacy, func(t *testing.T) {
			f.putSealed(t, legacy.ObjectKey(), []byte(strings.Replace(original, `"same"`, `"other"`, 1)))
		}},
		{"decryption", legacy, func(t *testing.T) {
			require.NoError(t, f.store.Put(t.Context(), legacy.ObjectKey(), []byte("damaged-"+secret)))
		}},
	} {
		t.Run(test.reason, func(t *testing.T) {
			ctx := t.Context()
			original, err := f.store.Get(ctx, test.row.ObjectKey())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.store.Put(ctx, test.row.ObjectKey(), original)) })
			test.write(t)
			code, out, errOut := run(t)
			if test.row == legacy {
				require.Equal(t, 1, code, "%s\n%s", out, errOut)
				require.Contains(t, out, "state-lost: 1\n")
			} else {
				require.Equal(t, 0, code, "%s\n%s", out, errOut)
				require.Contains(t, out, "history: 1\n")
			}
			require.Empty(t, errOut)
			require.Contains(t, out, test.row.ID)
			require.Contains(t, out, test.row.ObjectKey())
			require.Contains(t, out, "unreadable="+test.reason)
		})
	}
}

func TestStorageVerifyDeepConfigurationArchive(t *testing.T) {
	f := newVerifyFixture(t)
	config := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
	createVerifyRow(t, f.db, config, &config.ID)
	run := &models.Run{
		WorkspaceID: f.workspace.ID, ConfigurationVersionID: &config.ID,
		Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply,
	}
	createVerifyRow(t, f.db, run, &run.ID)

	archive := verifyTarball(t)
	key := config.TarballKey()
	sealed, err := f.sealer.EncryptAtRest(archive)
	require.NoError(t, err)
	damaged := bytes.Clone(sealed)
	damaged[0] = '!'

	var truncated bytes.Buffer
	gz := gzip.NewWriter(&truncated)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "main.tf", Mode: 0o600, Size: 16}))
	_, err = tw.Write([]byte("short"))
	require.NoError(t, err)
	// Finish the gzip stream while the tar entry still has an incomplete body.
	require.Error(t, tw.Close())
	require.NoError(t, gz.Close())

	for _, tc := range []struct {
		name string
		body []byte
		exit int
	}{
		{"legacy archive", archive, 0},
		{"sealed archive", sealed, 0},
		{"damaged ciphertext", damaged, 1},
		{"truncated legacy archive", truncated.Bytes(), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, f.store.Put(t.Context(), key, tc.body))
			var out, diagnostics bytes.Buffer
			code := verifyStorage(t.Context(), f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, false)
			require.Equal(t, tc.exit, code, "%s\n%s", &out, &diagnostics)
			require.Empty(t, diagnostics.String())
			if tc.exit == 1 {
				require.Contains(t, out.String(), "blocked: 1\n")
				require.Contains(t, out.String(), "row="+config.ID+" key=\""+key+"\" unreadable=invalid-archive")
			}
		})
	}
}

func TestStorageVerifyRejectsMixedKeptStateSelectors(t *testing.T) {
	f := newVerifyFixture(t)
	digest := sha256.Sum256([]byte("missing kept state"))
	row := &models.KeptState{
		OrganizationID: f.org.ID, WorkspaceID: f.workspace.ID, RunID: "run-kept",
		Attempt: 1, Parts: 1, Digest: digest[:], Status: models.KeptStateKept,
	}
	createVerifyRow(t, f.db, row, &row.ID)

	for _, tc := range []struct {
		kind string
		deep bool
	}{
		{"kept-state-part", true},
		{"kept-state", false},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			code := runStorageVerification(t.Context(), f.db, f.store, &out, &diagnostics, f.sealer, verificationOptions{
				deep: tc.deep,
				json: true,
				scope: storageverify.Scope{
					OrganizationID: f.org.ID, Kinds: map[string]bool{"state": true, tc.kind: true},
				},
			})
			require.Equal(t, 2, code, "%s\n%s", &out, &diagnostics)
			require.Empty(t, out.String())
			require.Contains(t, diagnostics.String(), tc.kind)
		})
	}
}

func TestStorageVerifyDeepRequiresKey(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "")
	t.Setenv("DEV_INSECURE_KEY", "")
	var out, diagnostics bytes.Buffer
	code := runStorage([]string{"verify", "--deep"}, &out, &diagnostics)
	require.Equal(t, 2, code)
	require.Empty(t, out.String())
	require.Contains(t, diagnostics.String(), "encryption key")
}

func TestStorageVerifyDeepKeptState(t *testing.T) {
	f := newVerifyFixture(t)
	const first, second = "kept-state-first", "kept-state-last"
	digest := sha256.Sum256([]byte(first + second))
	row := &models.KeptState{
		OrganizationID: f.org.ID, WorkspaceID: f.workspace.ID, RunID: "run-kept",
		Attempt: 1, Digest: digest[:], SizeBytes: int64(len(first + second)),
		Parts: 2, Status: models.KeptStateKept,
	}
	createVerifyRow(t, f.db, row, &row.ID)
	firstKey := models.KeptStatePartKey(row.WorkspaceID, row.ID, 0)
	secondKey := models.KeptStatePartKey(row.WorkspaceID, row.ID, 1)
	for _, test := range []struct {
		name   string
		reason string
		key    string
		write  func(*testing.T)
	}{
		{name: "healthy"},
		{"missing", "", secondKey, func(t *testing.T) {
			require.NoError(t, f.store.Delete(t.Context(), secondKey))
		}},
		{"damaged", "decryption", secondKey, func(t *testing.T) {
			require.NoError(t, f.store.Put(t.Context(), secondKey, []byte(second)))
		}},
		{"swapped", "digest", models.KeptStatePrefix(row.WorkspaceID, row.ID), func(t *testing.T) {
			f.putSealed(t, firstKey, []byte(second))
			f.putSealed(t, secondKey, []byte(first))
		}},
		{"shorter", "size", models.KeptStatePrefix(row.WorkspaceID, row.ID), func(t *testing.T) {
			f.putSealed(t, secondKey, []byte(second[:len(second)-1]))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.putSealed(t, firstKey, []byte(first))
			f.putSealed(t, secondKey, []byte(second))
			if test.write != nil {
				test.write(t)
			}
			for _, live := range []bool{false, true} {
				var out, diagnostics bytes.Buffer
				code := verifyStorage(t.Context(), f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, live)
				require.Empty(t, diagnostics.String())
				require.NotContains(t, out.String(), first)
				require.NotContains(t, out.String(), second)
				if test.key == "" {
					require.Zero(t, code, "%s", &out)
					require.Contains(t, out.String(), "state-lost: 0\n")
					continue
				}
				require.Equal(t, 1, code, "live=%t\n%s", live, &out)
				require.Contains(t, out.String(), "state-lost: 1\n")
				detail := "row=" + row.ID.String() + " key=\"" + test.key + "\""
				if test.reason != "" {
					detail += " unreadable=" + test.reason
				}
				require.Contains(t, out.String(), detail+"\n")
			}
		})
	}
}
