// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/state"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestStorageVerifyUnseenAfterRestore(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(fmt.Sprintf("published=%t", published), func(t *testing.T) {
			f := newVerifyFixture(t)
			ctx := t.Context()
			save := func(serial int) *models.StateVersion {
				if published {
					return f.saveState(t, serial)
				}
				row := &models.StateVersion{
					WorkspaceID: f.workspace.ID, Version: serial, Serial: &serial, Lineage: "restore-fixture",
				}
				require.NoError(t, f.states.PutStateObject(ctx, f.workspace.ID, serial, restoreState(serial)))
				require.NoError(t, f.db.Create(row).Error)
				t.Cleanup(func() {
					require.NoError(t, f.db.Transaction(func(tx *gorm.DB) error {
						if err := tx.Delete(&models.StateVersion{}, "id = ?", row.ID).Error; err != nil {
							return err
						}
						return tx.Delete(&models.StateObjectDisposal{}, "state_version_id = ?", row.ID).Error
					}))
				})
				return row
			}
			current, second, third := save(1), save(2), save(3)
			for _, row := range []*models.StateVersion{second, third} {
				require.NoError(t, f.db.Delete(&models.StateVersion{}, "id = ?", row.ID).Error)
				require.NoError(t, f.db.Delete(&models.StateObjectDisposal{}, "state_version_id = ?", row.ID).Error)
			}
			disposed := save(4)
			if published {
				// The fenced writer can reuse a public version number after the rollback.
				require.NotEqual(t, second.ObjectKey(), disposed.ObjectKey())
			}
			require.NoError(t, f.db.Delete(&models.StateVersion{}, "id = ?", disposed.ID).Error)

			older := f.putUnboundState(t, restoreState(0))
			divergent := f.putUnboundState(t, []byte(`{"version":4,"serial":0,"lineage":"other"}`))
			kept := models.KeptStatePartKey(f.workspace.ID, uuid.New(), 0)
			require.NoError(t, f.store.Put(ctx, kept, []byte("kept part")))
			pending := f.putUnboundState(t, restoreState(5))
			reservation := &models.StatePublication{
				ID: pending.PublicationID, WorkspaceID: f.workspace.ID, OwnerKind: "runner", OwnerID: uuid.New(),
				Digest: pending.Digest, EvidenceDigest: make([]byte, 32), Size: pending.Size,
			}
			createVerifyRow(t, f.db, reservation, &reservation.ID)

			var out, diagnostics bytes.Buffer
			code := verifyStorage(ctx, f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, false)
			require.Equal(t, 1, code, "%s\n%s", &out, &diagnostics)
			require.Empty(t, diagnostics.String())
			report := out.String()
			require.Contains(t, report, "state-unseen: 3\n")
			require.Contains(t, report, divergent.Key())
			require.Contains(t, report, "state-unfinalized: 1\n")
			require.Contains(t, report, "unreferenced: 2\n")
			for _, row := range []*models.StateVersion{second, third} {
				require.Contains(t, report, row.ObjectKey())
			}
			require.Contains(t, report, pending.Key())
			require.NotContains(t, report, current.ObjectKey())
			require.NotContains(t, report, disposed.ObjectKey())
			require.NotContains(t, report, older.Key())
			require.Contains(t, report, fmt.Sprintf("workspace=%q objects=2", f.workspace.ID))

			require.NoError(t, f.store.Put(ctx, pending.Key(), []byte(`{"serial":5}`)))
			out.Reset()
			code = verifyStorage(ctx, f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, false)
			require.Equal(t, 1, code, "%s\n%s", &out, &diagnostics)
			require.Empty(t, diagnostics.String())
			require.Contains(t, out.String(), fmt.Sprintf("key=%q unreadable=size", pending.Key()))
		})
	}
}

type keepRefusedState struct{ storage.Client }

func (keepRefusedState) Delete(context.Context, string) error {
	return errors.New("object cleanup unavailable")
}

func TestStorageVerifyRefusedWriteHasNoCatalogueTrace(t *testing.T) {
	f := newVerifyFixture(t)
	f.saveState(t, 1)
	writer := state.NewService(repository.NewStateVersionRepository(f.db), repository.NewStateLockRepository(f.db),
		repository.NewWorkspaceRepository(f.db), keepRefusedState{f.store}, nil, f.sealer)
	staged, err := writer.StageState(t.Context(), f.workspace.ID, restoreState(2))
	require.NoError(t, err)
	refusal := errors.New("refusing the staged save")
	err = writer.PublishStaged(t.Context(), staged, func(*gorm.DB) (bool, error) {
		return false, refusal
	})
	require.ErrorIs(t, err, refusal)

	// The refused save still has an intent until its object is cleaned up.
	var out, diagnostics bytes.Buffer
	code := verifyStorage(t.Context(), f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, false)
	require.Zero(t, code, out.String())
	require.Contains(t, out.String(), "unreferenced: 1\n")
	// Rewind the catalogue to before the write intent while retaining the bucket.
	require.NoError(t, f.db.Delete(&models.StatePublication{}, "id = ?", staged.PublicationID).Error)
	out.Reset()

	code = verifyStorage(t.Context(), f.db, f.store, f.org.ID, &out, &diagnostics, f.sealer, false)
	require.Equal(t, 1, code, "%s\n%s", &out, &diagnostics)
	require.Empty(t, diagnostics.String())
	require.Contains(t, out.String(), "state-unseen: 1\n")
	require.Contains(t, out.String(), staged.Key())
	require.Contains(t, out.String(), "may be newer than the current state and may also be left from a refused save")
	require.NotContains(t, strings.ToLower(out.String()), "state was lost")
}

func restoreState(serial int) []byte {
	return fmt.Appendf(nil, `{"version":4,"serial":%d,"lineage":"restore-fixture","resources":[]}`, serial)
}

// putUnboundState recreates bytes left in the bucket when the restored catalogue has no binding.
func (f verifyFixture) putUnboundState(t *testing.T, raw []byte) *state.StagedState {
	t.Helper()
	digest := sha256.Sum256(raw)
	staged := &state.StagedState{WorkspaceID: f.workspace.ID, PublicationID: uuid.New(), Digest: digest[:], Size: int64(len(raw))}
	f.putSealed(t, staged.Key(), raw)
	return staged
}
