// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
)

// TestStartup_RefusesAnInvalidMaximum: an operator's maximum that is not a number of seconds in its
// range stops the API at startup, naming the variable and the range, before it contacts
// the database (#1618, D4).
func TestStartup_RefusesAnInvalidMaximum(t *testing.T) {
	for _, value := range []string{"59", "2592001", "two hours"} {
		t.Run(value, func(t *testing.T) {
			db := tlstest.NewListener(t)
			code, out := runAPI(t, t.TempDir(), isolatedEnv(map[string]string{
				"STACKWEAVER_RUN_TIMEOUT_MAX": value, "DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": strconv.Itoa(db.Port()),
			}))
			if code == 0 || !strings.Contains(out, "STACKWEAVER_RUN_TIMEOUT_MAX") || !strings.Contains(out, "from 60 (1 minute) to 2592000 (30 days)") {
				t.Errorf("the API exited %d, want a refusal naming the variable and its range\n%s", code, out)
			}
			if n := db.Accepted(); n != 0 {
				t.Errorf("the database saw %d connection(s), want none", n)
			}
		})
	}
}
