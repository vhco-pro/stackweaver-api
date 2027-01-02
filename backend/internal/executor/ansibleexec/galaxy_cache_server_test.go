// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build engine

package ansibleexec

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/ansibleexec/galaxytest"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
)

// serverInstall is a job's install with the real ansible-galaxy from servers, in their order.
func serverInstall(t *testing.T, requirements string, cache *GalaxyCache, servers ...string) GalaxyInstall {
	t.Helper()
	realAnsible(t)
	repo := t.TempDir()
	writeFile(t, repo, "requirements.yml", requirements)
	writeFile(t, repo, "ansible.cfg", "[defaults]\n")
	env := append(ansible.InheritedEnv(), "ANSIBLE_HOME="+t.TempDir(), "ANSIBLE_CONFIG="+filepath.Join(repo, "ansible.cfg"))
	list := ""
	for i, url := range servers {
		name := string(rune('a' + i))
		if list != "" {
			list += ","
		}
		list += name
		env = append(env, "ANSIBLE_GALAXY_SERVER_"+string(rune('A'+i))+"_URL="+url)
	}
	return GalaxyInstall{JobDir: t.TempDir(), RepoDir: repo, Cache: cache, Env: append(env, galaxyServerListVar+"="+list)}
}

// installedEdition runs the install and returns the README of the collection acme.tools it staged.
func installedEdition(t *testing.T, in GalaxyInstall) string {
	t.Helper()
	dir, _, err := InstallGalaxyRequirements(t.Context(), &recordingSink{}, in)
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile(filepath.Join(dir, "ansible_collections", "acme", "tools", "README.md")) //nolint:gosec // G304: the test's own directory
	if err != nil {
		t.Fatal(err)
	}
	return string(readme)
}

// A collection in the cache belongs to the server it came from: a job that installs from another
// server gets that server's collection.
func TestInstallGalaxyRequirements_KeepsCachedCollectionsApartByServer(t *testing.T) {
	first := galaxytest.Collection{Namespace: "acme", Name: "tools", Version: "1.0.0", Edition: "first"}
	second := first
	second.Edition = "second"
	firstServer, secondServer := galaxytest.NewServer(t, first), galaxytest.NewServer(t, second)
	const requirements = "collections:\n  - name: acme.tools\n    version: 1.0.0\n"

	one := &GalaxyCache{}
	if got := installedEdition(t, serverInstall(t, requirements, one, firstServer.URL)); got != "# acme.tools\nfirst" {
		t.Fatalf("the first job installed %q", got)
	}
	if len(one.Manifest) != 1 {
		t.Fatalf("the first job reported %+v, want its collection", one.Manifest)
	}
	body := first.Artifact(t)
	entry := cachedEntry(runnercontract.CacheKindCollection, one.Manifest[0].Name, one.Manifest[0].Version, body)
	entry.Server = one.Manifest[0].Server
	cached := func() (*GalaxyCache, *int) {
		reader, served := cacheReader(t, map[string][]byte{entry.Path: body})
		return &GalaxyCache{Reader: reader, Entries: []runnercontract.CacheEntryRef{entry}}, served
	}
	for _, tt := range []struct {
		name, source, want string
		servers            []string
		fromCache          bool
	}{
		{"the same server", "", "first", []string{firstServer.URL + "/"}, true},
		{"another server", "", "second", []string{secondServer.URL}, false},
		{"another server before it", "", "second", []string{secondServer.URL, firstServer.URL}, false},
		{"a source by name", "b", "first", []string{secondServer.URL, firstServer.URL}, true},
		{"a source by address", secondServer.URL, "second", []string{firstServer.URL}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := requirements
			if tt.source != "" {
				req += "    source: " + tt.source + "\n"
			}
			cache, served := cached()
			if got := installedEdition(t, serverInstall(t, req, cache, tt.servers...)); got != "# acme.tools\n"+tt.want {
				t.Errorf("installed %q, want the %s server's collection", got, tt.want)
			}
			if (*served == 1) != tt.fromCache {
				t.Errorf("the cache served %d entries, want its use to be %v", *served, tt.fromCache)
			}
		})
	}
}
