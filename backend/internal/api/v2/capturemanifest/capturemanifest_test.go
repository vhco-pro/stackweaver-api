// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package capturemanifest

import (
	"encoding/json"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestOf_SaysThatTheCaptureReadATag(t *testing.T) {
	for want, manifest := range map[string]runnercontract.CaptureManifest{
		`{"lfs-pointer-count":0}`:                 {},
		`{"lfs-pointer-count":0,"from-tag":true}`: {FromTag: true},
	} {
		stored, err := manifest.Stored()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := json.Marshal(Of(stored)); err != nil || string(got) != want {
			t.Errorf("members = %s, %v, want %s", got, err, want)
		}
	}
}
