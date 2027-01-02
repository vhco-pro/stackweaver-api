// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"context"
	"errors"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// errRefNotABranch refuses a tag of the approved branch's name.
//
//nolint:staticcheck // ST1005: a sentence the user reads as the sync's outcome
var errRefNotABranch = errors.New("The inventory's ref is not a branch; a credential is used only with a branch")

// credentialEnv returns the variables of the inventory's credential for the plugins that the inventory
// files of the clone repo configure, its files written to the secret directory (#1320, D3). It fails,
// before anything is written or runs with the credential, when the credential may not be used with those
// files (D4).
func credentialEnv(ctx context.Context, cl *cloner, arts *runnercontract.WorkItemArtifacts, repo string, files []sourceFile, secrets *executor.SecretDir) ([]string, error) {
	if err := cl.requireApproved(ctx, repo, branchOf(arts.Clone), arts.Clone.Commit); err != nil {
		return nil, err
	}
	if err := checkCredentialPlugins(arts.Inventory.CredentialType, arts.InventoryPath, files); err != nil {
		return nil, err
	}
	_, env, err := materialize(arts.Inventory, secrets)
	return env, err
}

// checkCredentialPlugins fails unless a credential of the type may be used with the inventory files at
// rel: a file by itself configures a plugin of its cloud, and of a directory at least one does, and no
// file another plugin than constructed.
func checkCredentialPlugins(credentialType, rel string, files []sourceFile) error {
	if len(files) == 1 && files[0].name == rel {
		return runnercontract.CheckInventoryCredentialPlugin(credentialType, files[0].content)
	}
	sources := make([]runnercontract.InventorySource, 0, len(files))
	for _, f := range files {
		sources = append(sources, runnercontract.InventorySource{Name: f.name, Content: f.content})
	}
	return runnercontract.CheckInventoryCredentialDirectory(credentialType, sources)
}
