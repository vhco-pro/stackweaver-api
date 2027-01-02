// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// inventoryBurst is an inventory with hosts that each call a template, and the requests on it.
type inventoryBurst struct {
	*deleteFixture
	inv      deletable
	template *models.AnsibleJobTemplate
	playbook *models.AnsiblePlaybook
}

const callbackKey = "burst-host-config-key"

func newInventoryBurst(t *testing.T, queues v2routes.KeyQueues) *inventoryBurst {
	t.Helper()
	b := &inventoryBurst{deleteFixture: newDeleteFixture(t, queues)}
	b.inv = b.inventory(t)
	b.playbook = &models.AnsiblePlaybook{ID: uuid.New(), ProjectID: b.project, Name: "burst-" + uuid.NewString()[:8], PlaybookPath: "site.yml"}
	b.template = &models.AnsibleJobTemplate{
		ID: uuid.New(), ProjectID: b.project, Name: "burst-" + uuid.NewString()[:8], PlaybookID: b.playbook.ID, InventoryID: b.inv.id,
		AllowSimultaneous: true, AllowCallbacks: true, HostConfigKey: callbackKey,
	}
	b.create(t, models.NewHostedPool(b.org.ID), b.playbook, b.template)
	for i := range 5 {
		b.create(t, &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: b.inv.id, Name: fmt.Sprintf("10.7.0.%d", i+1), Enabled: true})
	}
	return b
}

// requests are 25 requests that do not touch each other's rows: launches, commands, callbacks and edits.
func (b *inventoryBurst) requests() map[string]*http.Request {
	all := map[string]*http.Request{}
	for i := range 5 {
		all[fmt.Sprintf("launch-%d", i)] = b.launch()
		all[fmt.Sprintf("command-%d", i)] = b.request(http.MethodPost, b.inv.path+"/actions/run-command", b.owner,
			`{"data":{"type":"ansible-jobs","attributes":{"module":"ping"}}}`)
		all[fmt.Sprintf("callback-%d", i)] = b.callback(i)
		all[fmt.Sprintf("host-%d", i)] = b.host(fmt.Sprintf("new-%d", i))
		all[fmt.Sprintf("group-%d", i)] = b.request(http.MethodPost, b.inv.path+"/groups", b.owner, fmt.Sprintf(
			`{"data":{"type":"ansible-groups","attributes":{"name":"group-%d"}}}`, i))
	}
	return all
}

func (b *inventoryBurst) launch() *http.Request {
	return b.request(http.MethodPost, "/api/v2/ansible/job-templates/"+b.template.ID.String()+"/launch", b.owner, "")
}

func (b *inventoryBurst) host(name string) *http.Request {
	return b.request(http.MethodPost, b.inv.path+"/hosts", b.owner, fmt.Sprintf(`{"data":{"type":"ansible-hosts","attributes":{"name":%q}}}`, name))
}

func (b *inventoryBurst) callback(i int) *http.Request {
	req := b.request(http.MethodPost, "/api/v2/ansible/job-templates/"+b.template.ID.String()+"/callback", "", fmt.Sprintf(`{"host_config_key":%q}`, callbackKey))
	req.RemoteAddr = fmt.Sprintf("10.7.0.%d:40000", i+1)
	return req
}

// answersSoon reports whether another organization's read is answered within a second.
func (b *inventoryBurst) answersSoon(t *testing.T, other *deleteFixture) bool {
	t.Helper()
	done := make(chan int, 1)
	go func() {
		done <- b.serve(other.request(http.MethodGet, "/api/v2/organizations/"+other.org.Name, other.owner, "")).Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Errorf("the other organization's read answered %d", code)
		}
		return true
	case <-time.After(time.Second):
		t.Cleanup(func() { <-done })
		return false
	}
}

// TestKeyQueue_Inventory proves that requests which wait for the lock of one inventory hold one connection
// of the API, so that other organizations are served meanwhile, and that each is carried out (#1275).
func TestKeyQueue_Inventory(t *testing.T) {
	t.Run("with the queue", func(t *testing.T) {
		queues := v2routes.NewKeyQueues()
		b := newInventoryBurst(t, queues)
		other := b.anotherOwner(t)
		release := b.holdSyncs(t, b.inv)
		wait := b.serveAll(t, b.requests())
		eventually(t, "24 requests wait in the queue", func() bool { return queues.Inventories.WaitingFor(b.inv.id.String()) == 24 })
		b.oneConnection(t)
		if !b.answersSoon(t, other) {
			t.Error("the other organization was not served while the requests waited")
		}
		release()
		b.carriedOut(t, wait())
	})
	t.Run("without the queue", func(t *testing.T) {
		b := newInventoryBurst(t, v2routes.KeyQueues{})
		other := b.anotherOwner(t)
		release := b.holdSyncs(t, b.inv)
		wait := b.serveAll(t, b.requests())
		b.fillsThePool(t)
		if b.answersSoon(t, other) {
			t.Error("the other organization was served, so the burst did not take the pool")
		}
		release()
		b.carriedOut(t, wait())
	})
}

// anotherOwner is the fixture with the owner of another organization.
func (f *deleteFixture) anotherOwner(t *testing.T) *deleteFixture {
	t.Helper()
	base := *f.keyQueueFixture
	base.org = &models.Organization{ID: uuid.New(), Name: "other-" + uuid.NewString()[:8]}
	f.create(t, base.org)
	return ownedFixture(t, &base)
}

// carriedOut asserts that every request of the burst succeeded and left its row.
func (b *inventoryBurst) carriedOut(t *testing.T, answers []answer) {
	t.Helper()
	for _, a := range answers {
		if a.Code != http.StatusCreated {
			t.Errorf("%s answered %d: %s", a.marker, a.Code, a.Body)
		}
	}
	for _, want := range []struct {
		model any
		n     int64
	}{{&models.AnsibleJob{}, 15}, {&models.AnsibleInventoryHost{}, 10}, {&models.AnsibleInventoryGroup{}, 5}} {
		var n int64
		if err := b.db.Model(want.model).Where("inventory_id = ?", b.inv.id).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != want.n {
			t.Errorf("the inventory has %d of %T, want %d", n, want.model, want.n)
		}
	}
}

// edits are one request for each kind of edit that takes the lock, by its name.
func (b *inventoryBurst) edits(t *testing.T) map[string]*http.Request {
	t.Helper()
	host := &models.AnsibleInventoryHost{ID: uuid.New(), InventoryID: b.inv.id, Name: "edited", Enabled: true}
	group := &models.AnsibleInventoryGroup{ID: uuid.New(), InventoryID: b.inv.id, Name: "edited"}
	source := &models.AnsibleInventorySource{ID: uuid.New(), InventoryID: b.inv.id, Name: "edited", Type: models.InventorySourceTypeCustom, Enabled: true}
	job := &models.AnsibleJob{
		ID: uuid.New(), ProjectID: b.project, Name: "done", InventoryID: b.inv.id, PlaybookID: &b.playbook.ID,
		JobType: models.AnsibleJobTypeRun, Status: models.AnsibleJobStatusSuccessful,
	}
	b.create(t, host, group, source, job)
	hostPath, groupPath := "/api/v2/ansible/hosts/"+host.ID.String(), "/api/v2/ansible/groups/"+group.ID.String()
	sourcePath := "/api/v2/ansible/inventory-sources/" + source.ID.String()
	patch := func(path, kind, id string) *http.Request {
		return b.request(http.MethodPatch, path, b.owner, fmt.Sprintf(`{"data":{"type":%q,"id":%q,"attributes":{"description":"new"}}}`, kind, id))
	}
	return map[string]*http.Request{
		"host create":     b.host("refused"),
		"host edit":       patch(hostPath, "ansible-hosts", host.ID.String()),
		"host delete":     b.remove(hostPath),
		"membership":      b.request(http.MethodPost, hostPath+"/groups/"+group.ID.String(), b.owner, ""),
		"membership end":  b.remove(hostPath + "/groups/" + group.ID.String()),
		"group edit":      patch(groupPath, "ansible-groups", group.ID.String()),
		"group delete":    b.remove(groupPath),
		"inventory edit":  patch(b.inv.path, "ansible-inventories", b.inv.id.String()),
		"source edit":     patch(sourcePath, "inventory-sources", source.ID.String()),
		"source delete":   b.remove(sourcePath),
		"source sync":     b.request(http.MethodPost, sourcePath+"/actions/sync", b.owner, ""),
		"relaunch":        b.request(http.MethodPost, "/api/v2/ansible/jobs/"+job.ID.String()+"/actions/relaunch", b.owner, ""),
		"template launch": b.launch(),
		"playbook launch": b.request(http.MethodPost, "/api/v2/organizations/"+b.org.Name+"/ansible/jobs", b.owner, fmt.Sprintf(
			`{"data":{"type":"ansible-jobs","attributes":{"name":"direct"},"relationships":{"playbook":{"data":{"type":"ansible-playbooks","id":%q}},"inventory":{"data":{"type":"ansible-inventories","id":%q}}}}}`, b.playbook.ID, b.inv.id)),
		"command": b.request(http.MethodPost, b.inv.path+"/actions/run-command", b.owner, `{"data":{"type":"ansible-jobs","attributes":{"module":"ping"}}}`),
	}
}

// TestKeyQueue_InventoryBusy proves that a launch or an edit whose turn does not come in time is refused
// with an answer that says to try again, and changes nothing, and that a callback waits for its turn.
func TestKeyQueue_InventoryBusy(t *testing.T) {
	t.Setenv("SERVER_WRITE_TIMEOUT", "1500ms") // a hand write waits for a third of it
	queues := v2routes.KeyQueues{Inventories: keyqueue.New("inventory", keyqueue.Options{Timeout: 500 * time.Millisecond})}
	b := newInventoryBurst(t, queues)
	edits := b.edits(t)
	release := holdKey(t, queues.Inventories, b.inv.id.String())
	callback := b.serveAll(t, map[string]*http.Request{"callback": b.callback(0)})
	for _, a := range b.serveAll(t, edits)() {
		handWrite := slices.Contains([]string{"host create", "host edit", "host delete", "membership", "membership end", "group edit", "group delete"}, a.marker)
		switch {
		case handWrite && (a.Code != http.StatusConflict || !strings.Contains(a.Body.String(), "inventory-busy")):
			t.Errorf("%s answered %d %s, want 409 with the code for a busy inventory", a.marker, a.Code, a.Body)
		case !handWrite && (a.Code != http.StatusServiceUnavailable || a.Header().Get("Retry-After") != "1"):
			t.Errorf("%s answered %d %s, want 503 with Retry-After", a.marker, a.Code, a.Body)
		}
	}
	for _, unchanged := range []struct {
		model any
		where string
		n     int64
	}{
		{&models.AnsibleJob{}, "inventory_id = ?", 1},
		{&models.WorkItem{}, "inventory_id = ?", 0},
		{&models.AnsibleInventoryHost{}, "inventory_id = ? AND description = ''", 6},
		{&models.AnsibleInventoryGroup{}, "inventory_id = ? AND description = ''", 1},
		{&models.AnsibleInventorySource{}, "inventory_id = ? AND description = ''", 1},
		{&models.AnsibleInventory{}, "id = ? AND description = ''", 1},
	} {
		var n int64
		if err := b.db.Model(unchanged.model).Where(unchanged.where, b.inv.id).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		if n != unchanged.n {
			t.Errorf("after the refusals there are %d of %T, want %d", n, unchanged.model, unchanged.n)
		}
	}
	release()
	if a := callback()[0]; a.Code != http.StatusCreated {
		t.Errorf("the callback that waited longer than a launch may answered %d: %s", a.Code, a.Body)
	}
}

// TestKeyQueue_InventorySyncBusy is TestKeyQueue_InventoryBusy for the sync of an inventory that has a repository.
func TestKeyQueue_InventorySyncBusy(t *testing.T) {
	t.Setenv("SERVER_WRITE_TIMEOUT", "1500ms")
	queues := v2routes.NewKeyQueues()
	f := newDeleteFixture(t, queues)
	id := f.connection(t).inventory
	if err := f.db.Model(&models.AnsibleInventory{}).Where("id = ?", id).UpdateColumn("inventory_path", "hosts.yml").Error; err != nil {
		t.Fatal(err)
	}
	defer holdKey(t, queues.Inventories, id.String())()
	w := f.serve(f.request(http.MethodPost, "/api/v2/ansible/inventories/"+id.String()+"/actions/sync", f.owner, ""))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
		t.Errorf("the sync answered %d: %s, want 503 with Retry-After", w.Code, w.Body)
	}
}

// TestKeyQueue_LaunchOfAClientThatLeft proves that a launch whose client goes while it waits still makes its job.
func TestKeyQueue_LaunchOfAClientThatLeft(t *testing.T) {
	queues := v2routes.NewKeyQueues()
	b := newInventoryBurst(t, queues)
	release := holdKey(t, queues.Inventories, b.inv.id.String())
	ctx, leave := context.WithCancel(t.Context())
	wait := b.serveAll(t, map[string]*http.Request{"launch": b.launch().WithContext(ctx)})
	eventually(t, "the launch waits", func() bool { return queues.Inventories.WaitingFor(b.inv.id.String()) == 1 })
	leave()
	release()
	wait()
	var jobs int64
	if err := b.db.Model(&models.AnsibleJob{}).Where("inventory_id = ?", b.inv.id).Count(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	if jobs != 1 {
		t.Errorf("the launch made %d jobs, want one", jobs)
	}
}

// TestKeyQueue_CommandOfAClientThatLeft proves that a command whose client goes while it waits gives its
// place up and makes no job.
func TestKeyQueue_CommandOfAClientThatLeft(t *testing.T) {
	queues := v2routes.KeyQueues{Inventories: keyqueue.New("inventory", keyqueue.Options{})} // no wait ends by itself
	b := newInventoryBurst(t, queues)
	release := holdKey(t, queues.Inventories, b.inv.id.String())
	ctx, leave := context.WithCancel(t.Context())
	command := b.request(http.MethodPost, b.inv.path+"/actions/run-command", b.owner, `{"data":{"type":"ansible-jobs","attributes":{"module":"ping"}}}`)
	wait := b.serveAll(t, map[string]*http.Request{"command": command.WithContext(ctx)})
	eventually(t, "the command waits", func() bool { return queues.Inventories.WaitingFor(b.inv.id.String()) == 1 })
	leave()
	eventually(t, "the command left the queue", func() bool { return queues.Inventories.WaitingFor(b.inv.id.String()) == 0 })
	release()
	wait()
	var jobs int64
	if err := b.db.Model(&models.AnsibleJob{}).Where("inventory_id = ?", b.inv.id).Count(&jobs).Error; err != nil {
		t.Fatal(err)
	}
	if jobs != 0 {
		t.Errorf("the command made %d jobs, want none", jobs)
	}
}

// TestKeyQueue_FailedRebuildIsRecordedInItsTurn proves that the record of a rebuild that could not be
// requested, which takes the inventory's lock, is written in the turn of the request.
func TestKeyQueue_FailedRebuildIsRecordedInItsTurn(t *testing.T) {
	var b *inventoryBurst
	var statuses []string
	queues := v2routes.KeyQueues{Inventories: keyqueue.New("inventory", keyqueue.Options{Hooks: keyqueue.Hooks{Released: func(string) {
		var inv models.AnsibleInventory
		if err := b.db.Take(&inv, "id = ?", b.inv.id).Error; err != nil {
			t.Error(err)
		}
		statuses = append(statuses, inv.LastSyncStatus)
	}}})}
	b = newInventoryBurst(t, queues)
	if err := b.db.Model(&models.AnsibleInventory{}).Where("id = ?", b.inv.id).UpdateColumn("type", models.InventoryTypeConstructed).Error; err != nil {
		t.Fatal(err)
	}
	if err := b.api.Callback().Create().Before("gorm:create").Register("test:refuse_work_items", func(tx *gorm.DB) {
		if tx.Statement.Table == "work_items" {
			_ = tx.AddError(errors.New("no work item for the test"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if w := b.serve(b.request(http.MethodPost, b.inv.path+"/actions/sync", b.owner, "")); w.Code != http.StatusInternalServerError {
		t.Fatalf("the sync answered %d: %s, want 500", w.Code, w.Body)
	}
	if !slices.Equal(statuses, []string{"failed"}) {
		t.Errorf("the turns ended with the status at %q, want one that had recorded the failure", statuses)
	}
}
