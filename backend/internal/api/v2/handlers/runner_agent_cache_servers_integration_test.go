// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A job is offered its collections and roles for each Galaxy server the pool caches them from, in a
// list of their own, and none that names no server.
func TestCacheDescriptor_GalaxyEntriesNameTheirServer(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	const commit = "0123456789abcdef0123456789abcdef01234567"
	const first, second = "https://first.example.test", "https://second.example.test"
	now := time.Now()
	seed := func(kind, name, version, server, content string, age time.Duration) string {
		t.Helper()
		e := f.seedNamedCacheEntry(t, store, f.orgA, kind, name, version, "", []byte(content), now.Add(-age))
		if err := f.db.Model(&models.CacheEntry{}).Where("id = ?", e.ID).Update("source_server", server).Error; err != nil {
			t.Fatal(err)
		}
		return server + " " + e.SHA256
	}
	want := []string{
		seed("collection", "ansible.posix", "2.2.2", first, "posix of the first", 2*time.Hour),
		seed("collection", "ansible.posix", "2.2.2", second, "posix of the second", time.Hour),
		seed("collection", "community.general", "9.4.0", first, "newest general of the first", 2*time.Hour),
		seed("collection", "community.general", "9.2.0", second, "only general of the second", 3*time.Hour),
		seed("role", "geerlingguy.pip", "3.0.3@"+commit, second, "pip of the second", time.Hour),
	}
	seed("collection", "community.general", "9.3.0", first, "older general of the first", time.Hour)
	seed("collection", "ansible.posix", "2.2.2", "", "posix of no server", 0)
	seed("role", "geerlingguy.pip", "3.0.3@"+commit, "", "pip of no server", 0)
	slices.Sort(want)

	pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "abc"})
	reqs := "collections:\n  - name: ansible.posix\n    version: 2.2.2\n  - community.general\nroles:\n  - name: geerlingguy.pip\n    version: 3.0.3\n"
	f.publishFixtureSnapshot(t, pb, store, gzTar(t, map[string]string{"site.yml": "", "requirements.yml": reqs}))
	code, tok := f.mintJobToken(t, r, svc, "a1", f.seedSnapshotJob(t, pb, f.runnerA1).ID.String(), "job")
	if code != http.StatusOK || tok.Cache == nil {
		t.Fatalf("mint: %d, cache %+v", code, tok.Cache)
	}
	if len(tok.Cache.Entries) != 0 {
		t.Errorf("entries = %+v, want the collections and roles in galaxy_entries alone", tok.Cache.Entries)
	}
	var got []string
	for _, e := range tok.Cache.GalaxyEntries {
		got = append(got, e.Server+" "+e.SHA256)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("galaxy entries = %q, want %q", got, want)
	}
}

// A job whose pool caches its content from no known server is offered nothing.
func TestCacheDescriptor_EntriesWithoutAServerAreNotOffered(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	now := time.Now()
	e := f.seedNamedCacheEntry(t, store, f.orgA, "collection", "ansible.posix", "2.2.2", "", []byte("posix"), now)
	if err := f.db.Model(&models.CacheEntry{}).Where("id = ?", e.ID).Update("source_server", "").Error; err != nil {
		t.Fatal(err)
	}
	pb := f.seedPlaybook(t, playbookSpec{cachedAt: &now, commit: "abc"})
	f.publishFixtureSnapshot(t, pb, store, gzTar(t, map[string]string{"site.yml": "", "requirements.yml": "collections:\n  - ansible.posix\n"}))
	code, tok := f.mintJobToken(t, r, svc, "a1", f.seedSnapshotJob(t, pb, f.runnerA1).ID.String(), "job")
	if code != http.StatusOK || tok.Cache != nil {
		t.Errorf("mint: %d, cache %+v, want no descriptor", code, tok.Cache)
	}
}

// A reported collection or role is handed out for verification when it names its server and the pool
// does not hold it from that server.
func TestCachePromotion_KeepsServersApart(t *testing.T) {
	f := setupAgentPrepFixture(t)
	f.cleanupPromotions(t)
	store := newSnapshotStore()
	r, svc := f.promotionRouter(store)
	f.seedNamedCacheEntry(t, store, f.orgA, "collection", "ansible.posix", "2.2.2", "", []byte("posix"), time.Now())
	const other = "https://other.example.test"
	collection := func(name, server string) runnercontract.CacheEntry {
		return runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, Name: name, Version: "2.2.2", Server: server}
	}
	f.completeWithManifest(t, r, svc, "completed", &runnercontract.CacheManifest{Entries: []runnercontract.CacheEntry{
		collection("ansible.posix", testGalaxyServer),
		collection("ansible.posix", other),
		collection("ansible.utils", ""),
		collection("ansible.netcommon", other+"/api/"),
		{Kind: runnercontract.CacheKindRole, Name: "acme.web", Version: "1.0.0"},
		{Kind: runnercontract.CacheKindGit, Name: "https://git.example.test/c.git", Version: "0123456789abcdef0123456789abcdef01234567", Server: other},
	}})
	var got []string
	for _, p := range f.heartbeatPromotions(t, r, "a1", f.runnerA1).CachePromotions {
		got = append(got, string(p.Entry.Kind)+" "+p.Entry.Name+" "+p.Entry.Server)
	}
	slices.Sort(got)
	if want := []string{"collection ansible.posix " + other, "git https://git.example.test/c.git "}; !slices.Equal(got, want) {
		t.Errorf("handed out %q, want %q", got, want)
	}
}

// An archive the pool already holds takes the server of the upload, whether it had another one or none.
func TestCache_AnUploadNamesTheServerOfAHeldArchive(t *testing.T) {
	f := setupAgentPrepFixture(t)
	f.cleanupPromotions(t)
	store := newSnapshotStore()
	r, _ := f.cacheRouter(t, store)
	posix := runnercontract.CacheEntry{Kind: runnercontract.CacheKindCollection, Name: "ansible.posix", Version: "2.2.2"}
	body := []byte("posix 2.2.2")
	held := f.seedNamedCacheEntry(t, store, f.orgA, "collection", posix.Name, posix.Version, "", body, time.Now())
	for _, recorded := range []string{"", "https://first.example.test"} {
		if err := f.db.Model(&models.CacheEntry{}).Where("id = ?", held.ID).Update("source_server", recorded).Error; err != nil {
			t.Fatal(err)
		}
		posix.Server = testGalaxyServer
		p := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, posix)
		if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("collection", sha256Hex(body), uploadQuery(p, posix)), body); got.Code != http.StatusOK {
			t.Fatalf("upload: %d, want 200 (%s)", got.Code, got.Body.String())
		}
		var row models.CacheEntry
		if err := f.db.First(&row, "id = ?", held.ID).Error; err != nil {
			t.Fatal(err)
		}
		if row.SourceServer != testGalaxyServer {
			t.Errorf("recorded server %q, after %q; want the upload's", row.SourceServer, recorded)
		}
	}
	if n := f.cacheRows(t, f.orgA); n != 1 {
		t.Errorf("%d cache entries, want the one archive", n)
	}
}

// An archive held under another version keeps the server it was stored for: the upload's server did
// not serve that version.
func TestCache_AnUploadOfAnotherVersionLeavesTheServer(t *testing.T) {
	f := setupAgentPrepFixture(t)
	f.cleanupPromotions(t)
	store := newSnapshotStore()
	r, _ := f.cacheRouter(t, store)
	const commit = "0123456789abcdef0123456789abcdef01234567"
	body := []byte("one archive of two tags")
	held := f.seedNamedCacheEntry(t, store, f.orgA, "role", "acme.web", "1.0@"+commit, "", body, time.Now())
	upload := runnercontract.CacheEntry{Kind: runnercontract.CacheKindRole, Name: "acme.web", Version: "2.0", Server: "https://second.example.test"}
	p := f.seedPromotion(t, f.orgA, &f.poolA, f.runnerA1, upload)
	upload.Version = "2.0@" + commit
	if got := cacheDo(t, r, "a1", http.MethodPut, cachePath("role", sha256Hex(body), uploadQuery(p, upload)), body); got.Code != http.StatusOK {
		t.Fatalf("upload: %d, want 200 (%s)", got.Code, got.Body.String())
	}
	var row models.CacheEntry
	if err := f.db.First(&row, "id = ?", held.ID).Error; err != nil {
		t.Fatal(err)
	}
	if row.SourceServer != testGalaxyServer || row.Version != "1.0@"+commit {
		t.Errorf("entry = %s of %q, want version 1.0 of its own server", row.Version, row.SourceServer)
	}
}

// A collection or role that names no server is served to no launcher and no job.
func TestCache_EntriesWithoutAServerAreNotServed(t *testing.T) {
	f := setupAgentPrepFixture(t)
	store := newSnapshotStore()
	r, svc := f.cacheRouter(t, store)
	run := f.seedRun(t, f.runnerA1)
	code, _ := f.mintJobToken(t, r, svc, "a1", run.ID, "job")
	if code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	for _, kind := range []string{"collection", "role"} {
		e := f.seedNamedCacheEntry(t, store, f.orgA, kind, "acme.tools", "1.0.0", "", []byte(kind), time.Now())
		for _, tt := range []struct {
			server   string
			launcher int
			job      int
		}{{testGalaxyServer, http.StatusOK, http.StatusOK}, {"", http.StatusNotFound, http.StatusForbidden}} {
			if err := f.db.Model(&models.CacheEntry{}).Where("id = ?", e.ID).Update("source_server", tt.server).Error; err != nil {
				t.Fatal(err)
			}
			if got := cacheDo(t, r, "a1", http.MethodGet, cachePath(kind, e.SHA256, nil), nil); got.Code != tt.launcher {
				t.Errorf("%s of server %q to the launcher: %d, want %d", kind, tt.server, got.Code, tt.launcher)
			}
			if got := cacheDo(t, r, "job", http.MethodGet, "/api/v2/runner/jobs/"+run.ID+"/blob/cache/"+kind+"/"+e.SHA256, nil); got.Code != tt.job {
				t.Errorf("%s of server %q to the job: %d, want %d", kind, tt.server, got.Code, tt.job)
			}
		}
	}
}
