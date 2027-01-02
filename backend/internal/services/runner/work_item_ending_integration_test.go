// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package runner

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// endingFixture is an organization with an agent pool and a monitor that ends only the fixture's items.
type endingFixture struct {
	*monitorCleanupFixture
	pool uuid.UUID
}

func newEndingFixture(t *testing.T) *endingFixture {
	t.Helper()
	f := &endingFixture{monitorCleanupFixture: newMonitorCleanupFixture(t)}
	f.pool = *f.newRunner.AgentPoolID
	f.monitor.onlyRuns, f.monitor.onlyItems = []string{}, []string{}
	f.monitor.healthySince = f.now.Add(-AbandonedAfter)
	// The fixture's run is no part of these tests: it is over, and neither launcher holds work.
	f.update(t, &models.Run{}, f.run.ID, map[string]any{"status": models.RunStatusApplied, "runner_id": nil})
	f.heartbeat(t, f.oldRunner.ID, 2*time.Hour)
	f.heartbeat(t, f.newRunner.ID, 2*time.Hour)
	f.update(t, &models.Runner{}, f.newRunner.ID, map[string]any{"capabilities": models.RunnerLabels{runnercontract.CapabilityWorkItems}})
	return f
}

func (f *endingFixture) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := f.db.Create(row).Error; err != nil {
			t.Fatalf("seeding %T: %v", row, err)
		}
		t.Cleanup(func() { f.db.Unscoped().Delete(row) })
	}
}

func (f *endingFixture) update(t *testing.T, model, id any, columns map[string]any) {
	t.Helper()
	if err := f.db.Model(model).Where("id = ?", id).UpdateColumns(columns).Error; err != nil {
		t.Fatal(err)
	}
}

func (f *endingFixture) heartbeat(t *testing.T, runner uuid.UUID, ago time.Duration) {
	t.Helper()
	f.update(t, &models.Runner{}, runner, map[string]any{"last_heartbeat_at": time.Now().Add(-ago), "status": models.RunnerStatusOnline})
}

// item seeds a pending work item of kind with its target, queued ago, and lets the monitor see it.
func (f *endingFixture) item(t *testing.T, kind string, queued time.Duration) *models.WorkItem {
	t.Helper()
	at := time.Now().Add(-queued)
	project := f.projectID(t)
	item := &models.WorkItem{OrganizationID: f.org.ID, ProjectID: &project, Kind: kind, AgentPoolID: &f.pool, QueuedAt: &at, CreatedAt: at, TimeoutSeconds: 3600}
	name := "ending-" + uuid.NewString()[:8]
	switch kind {
	case models.WorkItemInventoryFileSync, models.WorkItemConstructedRebuild, models.WorkItemDynamicSourceSync:
		inv := &models.AnsibleInventory{ID: uuid.New(), OrganizationID: f.org.ID, ProjectID: &project, Name: name, Type: models.InventoryTypeVCS, LastSyncStatus: "syncing", LastSyncSequence: 1}
		f.create(t, inv)
		item.InventoryID, item.SyncSequence = &inv.ID, 1
		if kind == models.WorkItemDynamicSourceSync {
			src := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: inv.ID, Name: name, Status: models.InventorySourceStatusSyncing, LastSyncSequence: 1}
			f.create(t, src)
			item.InventorySourceID = &src.ID
		}
	case models.WorkItemPlaybookSnapshot:
		playbook := &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: project, Name: name, LastSyncStatus: "syncing"}
		f.create(t, playbook)
		item.PlaybookID, item.PlaybookSnapshotSequence = &playbook.ID, 1
	case models.WorkItemModuleTagSnapshot:
		item.RequestedRef = "v1.0.0"
	case models.WorkItemConfigurationSnapshot, models.WorkItemConfigurationPrepare:
		cv := &models.ConfigurationVersion{WorkspaceID: f.run.WorkspaceID, Status: models.ConfigurationVersionStatusFetching}
		f.create(t, cv)
		run := &models.Run{WorkspaceID: f.run.WorkspaceID, AgentPoolID: &f.pool, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, ConfigurationVersionID: &cv.ID}
		f.create(t, run)
		item.RunID = &run.ID
		if kind == models.WorkItemConfigurationPrepare {
			prep := &models.Preparation{ID: "prep-" + uuid.NewString()[:16], ConfigurationVersionID: &cv.ID}
			f.create(t, prep)
			item.PreparationID = &prep.ID
		}
	}
	f.create(t, item)
	f.monitor.onlyItems = append(f.monitor.onlyItems, item.ID)
	return item
}

func (f *endingFixture) projectID(t *testing.T) uuid.UUID {
	t.Helper()
	var ws models.Workspace
	if err := f.db.Select("project_id").First(&ws, "id = ?", f.run.WorkspaceID).Error; err != nil {
		t.Fatal(err)
	}
	return ws.ProjectID
}

func (f *endingFixture) cycle(t *testing.T) {
	t.Helper()
	f.monitor.lastHealthy = f.now
	f.monitor.markStaleRunners(t.Context())
}

func (f *endingFixture) read(t *testing.T, id string) models.WorkItem {
	t.Helper()
	var got models.WorkItem
	if err := f.db.First(&got, "id = ?", id).Error; err != nil {
		t.Fatal(err)
	}
	return got
}

func (f *endingFixture) want(t *testing.T, id, status, reason string) {
	t.Helper()
	if got := f.read(t, id); got.Status != status || got.ErrorMessage != reason {
		t.Errorf("the %s is %s with %q, want %s with %q", got.Kind, got.Status, got.ErrorMessage, status, reason)
	}
}

// Work that no launcher of its pool could take for 30 minutes ends with the reason; work that waits its
// turn, and work the API cannot judge, goes on waiting (#1260, D1).
func TestMonitor_EndsAbandonedWorkItems(t *testing.T) {
	const sync = models.WorkItemInventoryFileSync
	for _, kind := range []string{sync, models.WorkItemConstructedRebuild, models.WorkItemDynamicSourceSync, models.WorkItemPlaybookSnapshot, models.WorkItemModuleTagSnapshot} {
		t.Run("nobody takes a "+kind, func(t *testing.T) {
			f := newEndingFixture(t)
			item := f.item(t, kind, 31*time.Minute)
			f.cycle(t)
			f.want(t, item.ID, models.WorkItemStatusFailed, abandonedItemMessage)
		})
	}
	online := func(engine models.RunnerType, ago time.Duration) func(*testing.T, *endingFixture) {
		return func(t *testing.T, f *endingFixture) {
			f.heartbeat(t, f.newRunner.ID, ago)
			f.update(t, &models.Runner{}, f.newRunner.ID, map[string]any{"runner_type": engine})
		}
	}
	for name, tc := range map[string]struct {
		kind    string
		queued  time.Duration
		arrange func(*testing.T, *endingFixture)
		ends    bool
	}{
		"requested 29 minutes ago":             {kind: sync, queued: 29 * time.Minute},
		"an old heartbeat":                     {kind: sync, queued: time.Hour, arrange: online(models.RunnerTypeAnsible, 31*time.Minute), ends: true},
		"a launcher heard from 29 minutes ago": {kind: sync, queued: time.Hour, arrange: online(models.RunnerTypeAnsible, 29*time.Minute)},
		"a launcher of the other engine":       {kind: sync, queued: time.Hour, arrange: online(models.RunnerTypeTofu, time.Second), ends: true},
		"a capture takes either engine":        {kind: models.WorkItemPlaybookSnapshot, queued: time.Hour, arrange: online(models.RunnerTypeTofu, time.Second)},
		"a busy launcher": {kind: sync, queued: time.Hour, arrange: func(t *testing.T, f *endingFixture) {
			online(models.RunnerTypeCombined, time.Second)(t, f)
			f.update(t, &models.Runner{}, f.newRunner.ID, map[string]any{"status": models.RunnerStatusBusy})
		}},
		"a launcher that is told to drain": {kind: sync, queued: time.Hour, arrange: func(t *testing.T, f *endingFixture) {
			online(models.RunnerTypeCombined, time.Second)(t, f)
			f.update(t, &models.Runner{}, f.newRunner.ID, map[string]any{"drain_requested_at": time.Now()})
		}, ends: true},
		"a launcher that takes no work items": {kind: sync, queued: time.Hour, arrange: func(t *testing.T, f *endingFixture) {
			online(models.RunnerTypeCombined, time.Second)(t, f)
			f.update(t, &models.Runner{}, f.newRunner.ID, map[string]any{"capabilities": models.RunnerLabels{}})
		}, ends: true},
		"the API was healthy for 29 minutes": {kind: sync, queued: time.Hour, arrange: func(_ *testing.T, f *endingFixture) {
			f.monitor.healthySince = f.now.Add(-29 * time.Minute)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEndingFixture(t)
			item := f.item(t, tc.kind, tc.queued)
			if tc.arrange != nil {
				tc.arrange(t, f)
			}
			f.cycle(t)
			if tc.ends {
				f.want(t, item.ID, models.WorkItemStatusFailed, abandonedItemMessage)
			} else {
				f.want(t, item.ID, models.WorkItemStatusPending, "")
			}
		})
	}
	t.Run("a hosted pool", func(t *testing.T) {
		f := newEndingFixture(t)
		group := "ending-" + uuid.NewString()[:8]
		pool := &models.AgentPool{ID: uuid.New(), OrganizationID: f.org.ID, Name: group, Kind: models.AgentPoolKindHosted, PlacementGroup: group}
		f.create(t, pool)
		beat := time.Now()
		other := &models.Runner{ID: uuid.New(), Name: group, Kind: models.RunnerKindHosted, HostedGroup: group + "-other", Capabilities: models.RunnerLabels{runnercontract.CapabilityWorkItems}, Status: models.RunnerStatusOnline, LastHeartbeatAt: &beat}
		f.create(t, other)
		item := f.item(t, sync, time.Hour)
		f.update(t, &models.WorkItem{}, item.ID, map[string]any{"agent_pool_id": pool.ID})
		f.update(t, &models.Runner{}, other.ID, map[string]any{"hosted_group": group})
		f.cycle(t)
		f.want(t, item.ID, models.WorkItemStatusPending, "")
		f.update(t, &models.Runner{}, other.ID, map[string]any{"hosted_group": group + "-other"})
		f.cycle(t)
		f.want(t, item.ID, models.WorkItemStatusFailed, abandonedItemMessage)
	})
	for _, kind := range []string{models.WorkItemConfigurationSnapshot, models.WorkItemConfigurationPrepare} {
		t.Run("a "+kind+" follows its run", func(t *testing.T) {
			f := newEndingFixture(t)
			item := f.item(t, kind, time.Hour)
			f.cycle(t)
			f.want(t, item.ID, models.WorkItemStatusPending, "")
			f.update(t, &models.Run{}, *item.RunID, map[string]any{"status": models.RunStatusCancelled, "error_message": "as it was"})
			var own models.Run
			if err := f.db.Select("configuration_version_id").First(&own, "id = ?", *item.RunID).Error; err != nil {
				t.Fatal(err)
			}
			other := &models.Run{WorkspaceID: f.run.WorkspaceID, AgentPoolID: &f.pool, Status: models.RunStatusPending, Operation: models.RunOperationPlanAndApply, ConfigurationVersionID: own.ConfigurationVersionID}
			f.create(t, other)
			f.cycle(t) // another run waits for the same configuration
			f.want(t, item.ID, models.WorkItemStatusPending, "")
			f.update(t, &models.Run{}, other.ID, map[string]any{"status": models.RunStatusCancelled})
			f.cycle(t)
			f.want(t, item.ID, models.WorkItemStatusFailed, abandonedItemMessage)
			var run models.Run
			if err := f.db.First(&run, "id = ?", *item.RunID).Error; err != nil {
				t.Fatal(err)
			}
			if run.Status != models.RunStatusCancelled || run.ErrorMessage != "as it was" {
				t.Errorf("the ended run became %s with %q", run.Status, run.ErrorMessage)
			}
		})
	}
	t.Run("a launcher comes online after the listing", func(t *testing.T) {
		f := newEndingFixture(t)
		item := f.item(t, sync, time.Hour)
		rule := repository.AbandonedWorkItems(time.Now().Add(-AbandonedAfter))
		listed, err := repository.NewWorkItemRepository(f.db).ListByRule(t.Context(), rule)
		if err != nil {
			t.Fatal(err)
		}
		if !containsItem(listed, item.ID) {
			t.Fatal("the rule did not list the item")
		}
		f.heartbeat(t, f.newRunner.ID, 0)
		f.refuses(t, item.ID, rule)
		f.want(t, item.ID, models.WorkItemStatusPending, "")
	})
}

func containsItem(items []models.WorkItem, id string) bool {
	for i := range items {
		if items[i].ID == id {
			return true
		}
	}
	return false
}

// refuses ends the item by rule and fails the test when it is ended.
func (f *endingFixture) refuses(t *testing.T, id string, rule repository.WorkItemRule) {
	t.Helper()
	ended, err := ansible.NewWorkItemRuntime(f.db, nil, nil).EndByRule(t.Context(), id, rule, "ended", func(*gorm.DB) error { return nil })
	if err != nil || ended {
		t.Errorf("an item that no longer meets the rule: ended %v, %v", ended, err)
	}
}

// Work whose launcher is lost runs again, until its tenth attempt (#1260, D3).
func TestLostLauncher_LastAttempt(t *testing.T) {
	lost := func(t *testing.T, f *endingFixture, kind string, attempt int) *models.WorkItem {
		t.Helper()
		item := f.item(t, kind, time.Hour)
		now := time.Now()
		f.update(t, &models.WorkItem{}, item.ID, map[string]any{"status": models.WorkItemStatusRunning, "runner_id": f.oldRunner.ID, "attempt": attempt, "started_at": now})
		f.update(t, &models.Runner{}, f.oldRunner.ID, map[string]any{"status": models.RunnerStatusOffline})
		f.heartbeat(t, f.newRunner.ID, 0)
		return item
	}
	for _, kind := range []string{models.WorkItemInventoryFileSync, models.WorkItemConfigurationSnapshot, models.WorkItemPlaybookSnapshot} {
		t.Run(kind, func(t *testing.T) {
			f := newEndingFixture(t)
			again := lost(t, f, kind, models.MaxWorkItemAttempts-1)
			last := lost(t, f, kind, models.MaxWorkItemAttempts)
			_, token, err := f.service.CreateJobToken(f.org.ID, &f.pool, apikey.JobPrincipal{Kind: models.JobTypeWorkItem, JobID: last.ID, RunnerID: f.oldRunner.ID, Attempt: models.MaxWorkItemAttempts}, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			f.cycle(t)
			f.want(t, again.ID, models.WorkItemStatusPending, "")
			f.want(t, last.ID, models.WorkItemStatusFailed, lastAttemptMessage)
			if !f.service.IsRevokedJobToken(token) {
				t.Error("the token of the ended attempt still works")
			}
		})
		t.Run(kind+" whose launcher returned", func(t *testing.T) {
			f := newEndingFixture(t)
			item := lost(t, f, kind, models.MaxWorkItemAttempts)
			f.heartbeat(t, f.oldRunner.ID, 0)
			f.refuses(t, item.ID, repository.LostLastAttempts())
			f.want(t, item.ID, models.WorkItemStatusRunning, "")
		})
	}
	t.Run("a busy sync holds up nothing else", func(t *testing.T) {
		f := newEndingFixture(t)
		busy := lost(t, f, models.WorkItemInventoryFileSync, models.MaxWorkItemAttempts-1)
		abandoned := f.item(t, models.WorkItemInventoryFileSync, time.Hour)
		f.heartbeat(t, f.newRunner.ID, time.Hour)
		err := f.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&models.WorkItem{}, "id = ?", busy.ID).Error; err != nil {
				return err
			}
			f.cycle(t)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		f.want(t, busy.ID, models.WorkItemStatusRunning, "")
		f.want(t, abandoned.ID, models.WorkItemStatusFailed, abandonedItemMessage)
	})
	t.Run("a busy workspace holds up nothing else", func(t *testing.T) {
		f := newEndingFixture(t)
		capture := lost(t, f, models.WorkItemConfigurationSnapshot, models.MaxWorkItemAttempts)
		sync := lost(t, f, models.WorkItemInventoryFileSync, models.MaxWorkItemAttempts-1)
		err := f.db.Transaction(func(tx *gorm.DB) error {
			if err := repository.NewWorkspaceRepository(tx).LockMutation(f.run.WorkspaceID); err != nil {
				return err
			}
			f.cycle(t)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		f.want(t, sync.ID, models.WorkItemStatusPending, "")
		f.want(t, capture.ID, models.WorkItemStatusRunning, "")
		f.cycle(t)
		f.want(t, capture.ID, models.WorkItemStatusFailed, lastAttemptMessage)
	})
}
