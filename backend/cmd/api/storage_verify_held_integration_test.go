// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/stretchr/testify/require"
)

func TestStorageVerifyHeld(t *testing.T) {
	f := newVerifyFixture(t)
	for _, hold := range []string{"state-lock", "apply-attempt", "manual-lock"} {
		for _, age := range []string{"older", "newer", "no-version"} {
			t.Run(hold+"/"+age, func(t *testing.T) {
				ws := &models.Workspace{ProjectID: f.project.ID, Name: hold + "-" + age}
				createVerifyRow(t, f.db, ws, &ws.ID)
				local := f
				local.workspace = ws
				if age != "no-version" {
					local.saveState(t, 1)
				}
				now := time.Now()
				since := now
				if age == "older" {
					since = now.Add(-48 * time.Hour)
				}
				holder := seedVerifyHold(t, local, hold, since, now.Add(time.Hour))
				exit, out, errOut := local.run(t, f.store)
				require.Equal(t, 0, exit, "%s\n%s", out, errOut)
				require.Empty(t, errOut)
				require.Contains(t, out, "held: 1\n")
				line := ""
				for candidate := range strings.SplitSeq(out, "\n") {
					if strings.HasPrefix(candidate, "  held ") {
						line = candidate
						break
					}
				}
				require.Contains(t, line, hold)
				require.Contains(t, line, ws.ID)
				require.Contains(t, line, holder)
				require.Contains(t, line, "age=")
				require.NotContains(t, out+errOut, "private lock reason")
			})
		}
	}
	t.Run("expired-state-lock", func(t *testing.T) {
		now := time.Now()
		seedVerifyHold(t, f, "state-lock", now.Add(-2*time.Hour), now.Add(-time.Hour))
		exit, out, errOut := f.run(t, f.store)
		require.Equal(t, 0, exit, "%s\n%s", out, errOut)
		require.Contains(t, out, "held: 0\n")
	})
}

func seedVerifyHold(t *testing.T, f verifyFixture, kind string, since, expires time.Time) string {
	t.Helper()
	switch kind {
	case "manual-lock":
		user := &models.User{ZitadelSubject: uuid.NewString(), Email: uuid.NewString() + "@example.invalid"}
		createVerifyRow(t, f.db, user, &user.ID)
		require.NoError(t, f.db.Model(f.workspace).Updates(map[string]any{
			"locked": true, "locked_by": user.ID, "locked_at": since, "locked_reason": "private lock reason",
		}).Error)
		t.Cleanup(func() {
			require.NoError(t, f.db.Model(f.workspace).Updates(map[string]any{
				"locked": false, "locked_by": nil, "locked_at": nil, "locked_reason": "",
			}).Error)
		})
		return user.ID.String()
	case "state-lock":
		lock := &models.StateLock{
			WorkspaceID: f.workspace.ID, LockID: uuid.NewString(), Operation: "apply", CreatedAt: since, ExpiresAt: expires,
		}
		createVerifyRow(t, f.db, lock, &lock.ID)
		return "" // A client-supplied lock token must stay out of the report.
	case "run-apply":
		// A canceled apply whose engine may still be stopping, without a state lock or an attempt.
		run := &models.Run{
			WorkspaceID: f.workspace.ID, Status: models.RunStatusCancelled,
			Operation: models.RunOperationPlanAndApply, HoldsState: true,
		}
		createVerifyRow(t, f.db, run, &run.ID)
		return run.ID
	default:
		run := &models.Run{
			WorkspaceID: f.workspace.ID, Status: models.RunStatusForceCanceled,
			Operation: models.RunOperationPlanAndApply, Attempt: 1,
		}
		createVerifyRow(t, f.db, run, &run.ID)
		hold := &models.RunnerMutationAttempt{
			WorkspaceID: f.workspace.ID, RunID: run.ID, Attempt: 1, OrganizationID: f.org.ID,
			LauncherID: uuid.New(), AgentPoolID: uuid.New(), ReportingCredentialID: uuid.New(),
			InputStateAbsent: true, PlanDigest: make([]byte, 32),
			AuthorizedAt: since, ExecutionDeadline: since.Add(time.Hour), ReportDeadline: since.Add(2 * time.Hour),
		}
		createVerifyRow(t, f.db, hold, &hold.ID)
		return run.ID
	}
}
