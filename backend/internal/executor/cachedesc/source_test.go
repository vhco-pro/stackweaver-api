// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package cachedesc

import "testing"

func TestParseRequirements_Source(t *testing.T) {
	for name, tt := range map[string]struct{ src, want string }{
		"none":             {"collections:\n  - {name: acme.tools}\n", ""},
		"a bare name":      {"collections:\n  - acme.tools\n", ""},
		"an address":       {"collections:\n  - {name: acme.tools, source: https://hub.example.test/}\n", "https://hub.example.test/"},
		"a name":           {"collections:\n  - {name: acme.tools, source: hub}\n", "hub"},
		"an alias":         {"hub: &h hub\ncollections:\n  - {name: acme.tools, source: *h}\n", "hub"},
		"a merge key":      {"x: &x {source: hub}\ncollections:\n  - {<<: *x, name: acme.tools}\n", "hub"},
		"an explicit null": {"collections:\n  - {name: acme.tools, source: null}\n", ""},
		"a list":           {"collections:\n  - {name: acme.tools, source: [hub]}\n", "unreadable"},
	} {
		reqs, err := ParseRequirements([]byte(tt.src))
		if err != nil || len(reqs.Collections) != 1 {
			t.Fatalf("%s: %+v, %v", name, reqs, err)
		}
		if got := reqs.Collections[0]; got.Name != "acme.tools" || got.Source != tt.want {
			t.Errorf("%s: %+v, want source %q", name, got, tt.want)
		}
	}
}
