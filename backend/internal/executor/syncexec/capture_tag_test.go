// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/vcs/gitfixture"
)

// A playbook may name a tag where it names a branch, and Git prefers the branch when both exist. The
// manifest says which of them the capture read.
func TestExecute_PlaybookSnapshotRecordsATag(t *testing.T) {
	const token = "fixture-tag-token" //nolint:gosec // G101: a test value
	server := gitfixture.NewHTTPS(t)
	server.Protect("git", token)
	repo := gitfixture.NewRepo(t, server.Root, "plays.git")
	repo.Commit(map[string]*string{"site.yml": text("- hosts: all\n")})
	repo.Git("tag", "-a", "-m", "release", "v1")
	repo.Git("tag", "both")
	repo.Git("update-ref", "refs/tags/HEAD", "main") // makes the name ambiguous in every clone that fetches it
	repo.Git("push", "origin", "refs/tags/v1", "refs/tags/both", "refs/tags/HEAD", "main:refs/heads/both")
	for name, want := range map[string]bool{"main": false, "v1": true, "both": false, "": false} {
		t.Run("name "+name, func(t *testing.T) {
			api := &fakeAPI{arts: runnercontract.WorkItemArtifacts{
				ContractVersion: runnercontract.Version, JobID: "wi-snap", Kind: models.WorkItemPlaybookSnapshot, PlaybookPath: "site.yml",
				Clone: &runnercontract.CloneSource{
					URL: server.Address + "/plays.git", Branch: name, Username: "git", Token: token,
					CheckAddress: true, PrivateHost: true, CACertificate: server.CA,
				},
			}}
			client := executor.NewClient(api.serve(t).URL, "job-token", "runner")
			if res := Execute(t.Context(), client, "wi-snap", Options{WorkRoot: t.TempDir()}); res.Status != "completed" {
				t.Fatalf("the capture ended %q: %s", res.Status, res.ErrorMessage)
			}
			manifest, err := runnercontract.DecodeCaptureManifest(api.snapshot[len(api.snapshot)-api.manifestSize:])
			if err != nil {
				t.Fatal(err)
			}
			if manifest.FromTag != want {
				t.Errorf("the capture of %q records a tag: %v, want %v", name, manifest.FromTag, want)
			}
		})
	}
}
