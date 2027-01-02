// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"os"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/cachedesc"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"gopkg.in/yaml.v3"
)

// defaultGalaxyServer is where ansible-galaxy installs from when nothing names a server.
const defaultGalaxyServer = "https://galaxy.ansible.com"

// installServers are the Galaxy servers of one install, each as runnercontract.GalaxyServerID.
type installServers struct {
	// first is the server of roles and of collections that name none; empty when it is not clear.
	// Among servers with the same version of a collection ansible-galaxy takes the first.
	first string
	// named holds the servers of the list by name.
	named map[string]string
}

// of is the server r installs from, or "" when it is not clear. Without an exact version
// ansible-galaxy compares what every server of the list has.
func (s installServers) of(r cachedesc.Requirement) string {
	if r.Source == "" {
		if len(s.named) > 1 && !r.Pinned() {
			return ""
		}
		return s.first
	}
	if server, ok := s.named[r.Source]; ok {
		return server
	}
	return runnercontract.GalaxyServerID(r.Source)
}

// installServers reads the servers as the ansible-galaxy commands of the install do: from their
// environment, and otherwise from the ansible.cfg they use. What it cannot read for certain it leaves
// empty, and the collections and roles then come from their server instead of the cache.
func (in GalaxyInstall) installServers() installServers {
	env := slices.Concat(in.env(), in.AuthEnv)
	cfg := firstExisting(ansibleCfgCandidates(envLookup(env, "ANSIBLE_CONFIG"), in.RepoDir, envLookup(env, "HOME")))
	if cfg != "" {
		if _, err := os.ReadFile(cfg); err != nil { //nolint:gosec // G304: the job's ansible.cfg
			return installServers{}
		}
	}
	// Every section inherits the settings of this one.
	if cfgValue(cfg, "DEFAULT", "server_list", "server", "url") != "" {
		return installServers{}
	}
	list, set := lookupEnv(env, galaxyServerListVar)
	if !set {
		list = cfgValue(cfg, "galaxy", "server_list")
	}
	var names []string
	for name := range strings.SplitSeq(list, ",") {
		if name = unquote(name); name != "" {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		server, set := lookupEnv(env, "ANSIBLE_GALAXY_SERVER")
		if !set {
			server = cfgValue(cfg, "galaxy", "server")
		}
		if !set && server == "" {
			server = defaultGalaxyServer
		}
		return installServers{first: runnercontract.GalaxyServerID(unquote(server))}
	}
	out := installServers{named: map[string]string{}}
	for _, name := range names {
		server, set := lookupEnv(env, executor.GalaxyServerVars(name)[0])
		if !set {
			server = cfgValue(cfg, "galaxy_server."+name, "url")
		}
		out.named[name] = runnercontract.GalaxyServerID(unquote(server))
	}
	out.first = out.named[names[0]]
	return out
}

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// firstExisting is the first of paths that can be read, or "".
func firstExisting(paths []string) string {
	for _, path := range paths {
		if f, err := os.Open(path); err == nil { //nolint:gosec // G304: the ansible.cfg locations of the job
			_ = f.Close()
			return path
		}
	}
	return ""
}

// cfgValue is the value of the first of keys that the section of the ansible.cfg at path sets.
func cfgValue(path, section string, keys ...string) string {
	f, err := os.Open(path) //nolint:gosec // G304: the job's ansible.cfg
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	return readIniValue(f, section, keys)
}

// collectionServer is the server that the source metadata at path names, which ansible-galaxy writes
// beside a collection from a Galaxy server; "" when there is none or it names no server.
func collectionServer(path string) string {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the job's staging directory
	if err != nil {
		return ""
	}
	var source struct {
		Server string `yaml:"server"`
	}
	if yaml.Unmarshal(data, &source) != nil {
		return ""
	}
	return runnercontract.GalaxyServerID(source.Server)
}
