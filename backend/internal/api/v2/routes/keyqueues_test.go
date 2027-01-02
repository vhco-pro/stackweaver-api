// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"testing"
	"time"
)

// A launch is refused while the server can still write the answer, whatever write timeout the operator set.
func TestLaunchWaitFollowsTheWriteTimeout(t *testing.T) {
	for writeTimeout, want := range map[string]time.Duration{
		"": 15 * time.Second, "30s": 15 * time.Second, "6s": 3 * time.Second, "5m": 15 * time.Second, "0": 15 * time.Second,
	} {
		t.Setenv("SERVER_WRITE_TIMEOUT", writeTimeout)
		if got := NewKeyQueues().Inventories.Timeout(); got != want {
			t.Errorf("with a write timeout of %q a launch waits %s, want %s", writeTimeout, got, want)
		}
	}
}
