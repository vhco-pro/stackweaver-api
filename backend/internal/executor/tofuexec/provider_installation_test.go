// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"os"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// A provider mirror holds copies of public providers. The platform's own registry is where its private
// ones are, so a run installs those from the registry and every other one from the mirror.
func TestRunVars_TheOwnRegistryIsReachedBesideAMirror(t *testing.T) {
	const own = `"stackweaver.example.test/*/*"`
	for _, tc := range []struct {
		name            string
		cached          []string
		mirror, direct  string
		withoutRegistry bool
	}{
		{name: "nothing cached", mirror: "exclude = [" + own + "]", direct: "include = [" + own + "]"},
		{
			name: "a cached provider", cached: []string{"registry.opentofu.org/hashicorp/null"},
			mirror: `exclude = ["registry.opentofu.org/hashicorp/null", ` + own + "]", direct: "include = [" + own + "]",
		},
		{name: "no registry token", withoutRegistry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secrets, err := executor.NewSecretDir(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			arts := &runnercontract.TofuArtifacts{Mirror: &runnercontract.Mirror{ProviderNetworkMirror: "https://mirror.example.test/"}}
			if !tc.withoutRegistry {
				arts.Registry = &runnercontract.RegistryBlock{Hosts: []runnercontract.RegistryHostToken{{Host: "stackweaver.example.test", Token: "fixture"}}}
			}
			use := &cacheUse{include: tc.cached}
			if len(tc.cached) > 0 {
				use.mirror = t.TempDir()
			}
			vars, _, err := runVars(t.Context(), arts, secrets, use)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(vars["TF_CLI_CONFIG_FILE"])
			if err != nil {
				t.Fatal(err)
			}
			config := strings.Join(strings.Fields(string(raw)), " ")
			_, mirror, _ := strings.Cut(config, "network_mirror {")
			mirror, _, _ = strings.Cut(mirror, "}")
			if !strings.Contains(mirror, `url = "https://mirror.example.test/"`) || !strings.Contains(mirror, tc.mirror) {
				t.Errorf("network mirror = %q, want it to hold %q", mirror, tc.mirror)
			}
			_, direct, found := strings.Cut(config, "direct {")
			if found == tc.withoutRegistry || !strings.Contains(direct, tc.direct) {
				t.Errorf("configuration = %s, want a direct block with %q", config, tc.direct)
			}
		})
	}
}
