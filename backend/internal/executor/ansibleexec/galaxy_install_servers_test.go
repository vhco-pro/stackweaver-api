// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// The servers of an install are read as ansible-galaxy reads them: a variable before the file, the
// list before the single server, and nothing where the answer is not clear.
func TestGalaxyInstall_InstallServers(t *testing.T) {
	const hub, pub = "https://hub.example.test", "https://pub.example.test"
	const file = "[galaxy]\nserver_list = hub, pub\n[galaxy_server.hub]\nurl = " + hub + "/api/\n[galaxy_server.pub]\nurl=\"" + pub + "/\" ; public\n"
	for _, tt := range []struct {
		name, cfg string
		env, auth []string
		source    string
		want      string
	}{
		{name: "nothing configured", want: defaultGalaxyServer},
		{name: "one server in the file", cfg: "[galaxy]\nserver = " + hub + "\n", want: hub},
		{name: "one server in the environment", cfg: "[galaxy]\nserver = " + hub + "\n", env: []string{"ANSIBLE_GALAXY_SERVER=" + pub}, want: pub},
		{name: "a list in the file", cfg: file, want: hub},
		{name: "a list in the environment", cfg: file, env: []string{galaxyServerListVar + "=pub,hub"}, want: pub},
		{name: "a list that comes with a credential", cfg: file, env: []string{galaxyServerListVar + "=hub"}, auth: []string{galaxyServerListVar + "=pub"}, want: pub},
		{name: "an address in the environment", cfg: file, auth: []string{"ANSIBLE_GALAXY_SERVER_HUB_URL=https://other.example.test"}, want: "https://other.example.test"},
		{name: "an empty list in the environment", cfg: file, env: []string{galaxyServerListVar + "="}, want: defaultGalaxyServer},
		{name: "a server without an address", cfg: "[galaxy]\nserver_list = hub\n"},
		{name: "a long comment before the server", cfg: "# " + strings.Repeat("x", 100_000) + "\n[galaxy]\nserver = " + hub + "\n", want: hub},
		{name: "a template", cfg: "[galaxy]\nserver = https://{{ hub }}/\n"},
		{name: "settings every section inherits", cfg: "[DEFAULT]\nserver_list = hub\n[galaxy]\n"},
		{name: "a source by name", cfg: file, source: "pub", want: pub},
		{name: "a source by address", cfg: file, source: pub + "/api/", want: pub},
		{name: "a source outside the list", cfg: file, source: "https://third.example.test", want: "https://third.example.test"},
		{name: "a source that names nothing", cfg: file, source: "third"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := t.TempDir()
			writeFile(t, repo, "ansible.cfg", tt.cfg)
			in := GalaxyInstall{RepoDir: repo, Env: append([]string{"ANSIBLE_CONFIG=" + filepath.Join(repo, "ansible.cfg")}, tt.env...), AuthEnv: tt.auth}
			if got := in.installServers().of(cachedesc.Requirement{Name: "acme.tools", Version: "1.0.0", Source: tt.source}); got != tt.want {
				t.Errorf("server = %q, want %q", got, tt.want)
			}
		})
	}
}

// A job takes a collection or role from the cache only when it comes from the server the job would
// install it from. Roles ignore a source, as ansible-galaxy does.
func TestInstallGalaxyRequirements_UsesTheCacheOfItsServer(t *testing.T) {
	const hub, pub = "https://hub.example.test", "https://pub.example.test"
	const pin = "collections:\n  - name: acme.tools\n    version: 1.0.0\n"
	const role = "roles:\n  - name: acme.web\n    version: 1.0.0\n"
	for _, tt := range []struct {
		name, requirements string
		// servers are those of the cached entries.
		servers []string
		want    string
	}{
		{"the first server's collection", pin, []string{pub, hub}, hub},
		{"another server's collection", pin, []string{pub}, ""},
		{"a collection without a server", pin, []string{""}, ""},
		{"a source by name", pin + "    source: pub\n", []string{pub, hub}, pub},
		{"a source by address", pin + "    source: " + pub + "/\n", []string{pub, hub}, pub},
		{"a source through a merge key", "x: &x {source: pub}\ncollections:\n  - <<: *x\n    name: acme.tools\n    version: 1.0.0\n", []string{pub, hub}, ""},
		{"no exact version", "collections:\n  - acme.tools\n", []string{pub, hub}, ""},
		{"a range", "collections:\n  - name: acme.tools\n    version: \">=1.0.0\"\n", []string{pub, hub}, ""},
		{"two sources", pin + "  - name: acme.tools\n    version: 1.0.0\n    source: pub\n", []string{pub, hub}, ""},
		{"the first server's role", role, []string{pub, hub}, hub},
		{"another server's role", role, []string{pub}, ""},
		{"a role without a server", role, []string{""}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := newGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", tt.requirements)
			kind, name, version := runnercontract.CacheKindCollection, "acme.tools", "1.0.0"
			if strings.HasPrefix(tt.requirements, "roles") {
				kind, name, version = runnercontract.CacheKindRole, "acme.web", "1.0.0@0123456789abcdef0123456789abcdef01234567"
			}
			var entries []runnercontract.CacheEntryRef
			blobs, served := map[string][]byte{}, map[string]string{}
			for _, server := range tt.servers {
				body := []byte("content of " + server)
				entry := cachedEntry(kind, name, version, body)
				entry.Server = server
				blobs[entry.Path], served[entry.SHA256] = body, server
				entries = append(entries, entry)
			}
			reader, count := cacheReader(t, blobs)
			env := append(ansible.InheritedEnv(), galaxyServerListVar+"=hub,pub", "ANSIBLE_GALAXY_SERVER_HUB_URL="+hub+"/", "ANSIBLE_GALAXY_SERVER_PUB_URL="+pub+"/api/")
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Env: env, Cache: &GalaxyCache{Reader: reader, Entries: entries}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			cached := stub.lines(t, "cached.log")
			if tt.want == "" {
				if *count != 0 || cached != nil {
					t.Errorf("took %d entries from the cache: %q", *count, cached)
				}
				return
			}
			if *count != 1 || len(cached) != 1 {
				t.Fatalf("took %d entries from the cache, want one: %q", *count, cached)
			}
			files, err := filepath.Glob(filepath.Join(in.JobDir, "galaxy", "cached", "*.tar.gz"))
			if err != nil || len(files) != 1 {
				t.Fatalf("cached files = %v, %v", files, err)
			}
			if got := readText(t, files[0]); got != "content of "+tt.want {
				t.Errorf("installed the %q", got)
			}
		})
	}
}

// What a job reports names the server each came from: the one ansible-galaxy recorded for a
// collection, and the job's first for a role. Without one it is not reported.
func TestInstallGalaxyRequirements_ReportsTheServer(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  []string
		want []string
	}{
		{"a server of the job", []string{galaxyServerListVar + "=hub", "ANSIBLE_GALAXY_SERVER_HUB_URL=https://hub.example.test/api/"}, []string{"acme.tools https://galaxy.ansible.com", "acme.web https://hub.example.test"}},
		{"a server that is not clear", []string{galaxyServerListVar + "=hub"}, []string{"acme.tools https://galaxy.ansible.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := newGalaxyStub(t)
			writeFile(t, stub.dir, "installs", "acme tools 1.0.0\n")
			writeFile(t, stub.dir, "roles", "acme.web 1.0.0\n")
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", "collections:\n  - acme.tools\nroles:\n  - acme.web\n")
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Env: append(ansible.InheritedEnv(), tt.env...), Cache: &GalaxyCache{}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range in.Cache.Manifest {
				got = append(got, e.Name+" "+e.Server)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("reported %q, want %q", got, tt.want)
			}
		})
	}
}

// A collection of another server is not taken from the cache when several files name collections: an
// earlier one can install it as a dependency from the job's first server.
func TestInstallGalaxyRequirements_SeveralFilesOfSeveralServers(t *testing.T) {
	const hub, pub = "https://hub.example.test", "https://pub.example.test"
	for _, tt := range []struct {
		name, source, server string
		want                 int
	}{
		{"the first server's", "", hub, 1},
		{"another server's", "    source: pub\n", pub, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "collections/requirements.yml", "collections:\n  - name: acme.parent\n    version: 1.0.0\n")
			writeFile(t, repo, "requirements.yml", "collections:\n  - name: acme.tools\n    version: 1.0.0\n"+tt.source)
			body := []byte("tools")
			entry := cachedEntry(runnercontract.CacheKindCollection, "acme.tools", "1.0.0", body)
			entry.Server = tt.server
			reader, served := cacheReader(t, map[string][]byte{entry.Path: body})
			env := append(ansible.InheritedEnv(), galaxyServerListVar+"=hub,pub", "ANSIBLE_GALAXY_SERVER_HUB_URL="+hub, "ANSIBLE_GALAXY_SERVER_PUB_URL="+pub)
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Env: env, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{entry}}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			if *served != tt.want {
				t.Errorf("took %d collections from the cache, want %d", *served, tt.want)
			}
		})
	}
}

// A cached role that depends on others, or may do so, is installed from its server.
func TestInstallGalaxyRequirements_ACachedRoleWithDependencies(t *testing.T) {
	for _, tt := range []struct {
		name, file, content string
		want                bool
	}{
		{"none", "web-1/meta/main.yml", "galaxy_info: {}\ndependencies: []\n", true},
		{"some", "web-1/meta/main.yml", "dependencies:\n  - acme.base\n", false},
		{"some in the other extension", "web-1/meta/main.yaml", "dependencies: [acme.base]\n", false},
		{"a requirements file", "web-1/meta/requirements.yml", "- acme.base\n", false},
		{"not readable", "web-1/meta/main.yml", "dependencies: {\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stub := newGalaxyStub(t)
			repo := t.TempDir()
			writeFile(t, repo, "requirements.yml", "roles:\n  - name: acme.web\n    version: 1.0.0\n  - name: acme.base\n    version: 1.0.0\n")
			body := tarGz(t, tt.file, tt.content)
			role := cachedEntry(runnercontract.CacheKindRole, "acme.web", "1.0.0@0123456789abcdef0123456789abcdef01234567", body)
			reader, _ := cacheReader(t, map[string][]byte{role.Path: body})
			in := GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Cache: &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{role}}}
			if _, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in); err != nil {
				t.Fatal(err)
			}
			if got := len(stub.lines(t, "cached.log")) == 1; got != tt.want {
				t.Errorf("installed from the cache = %t, want %t", got, tt.want)
			}
		})
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
