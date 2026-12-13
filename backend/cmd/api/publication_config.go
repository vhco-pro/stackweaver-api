// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/state"
)

type publicationInstallation struct {
	MemoryBytes         int64                               `json:"memory_bytes"`
	ScratchBytes        int64                               `json:"scratch_bytes"`
	Operations          int                                 `json:"operations"`
	ScratchDirectory    string                              `json:"scratch_directory"`
	MinimumReadTimeout  string                              `json:"minimum_read_timeout"`
	MinimumWriteTimeout string                              `json:"minimum_write_timeout"`
	Profiles            []runnercontract.PublicationProfile `json:"profiles"`
}

func statePublicationCapacity(path string, readTimeout, writeTimeout time.Duration) (*state.PublicationCapacity, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // An installation without this option has no qualified publication profiles.
	}
	installation, err := readPublicationInstallation(path)
	if err != nil {
		return nil, err
	}
	minRead, rErr := time.ParseDuration(installation.MinimumReadTimeout)
	minWrite, wErr := time.ParseDuration(installation.MinimumWriteTimeout)
	if rErr != nil || wErr != nil || minRead <= 0 || minWrite <= 0 || readTimeout < minRead || writeTimeout < minWrite {
		return nil, errors.New("HTTP timeouts do not meet the qualified state publication profile")
	}
	limits := state.PublicationBudget{
		MemoryBytes: installation.MemoryBytes, ScratchBytes: installation.ScratchBytes, Operations: installation.Operations,
	}
	return state.NewPublicationCapacity(limits, installation.Profiles, func(profile runnercontract.PublicationProfile) bool {
		fresh, err := readPublicationInstallation(path)
		if err != nil || fresh.MemoryBytes != installation.MemoryBytes || fresh.ScratchBytes != installation.ScratchBytes ||
			fresh.Operations != installation.Operations || fresh.ScratchDirectory != installation.ScratchDirectory ||
			fresh.MinimumReadTimeout != installation.MinimumReadTimeout || fresh.MinimumWriteTimeout != installation.MinimumWriteTimeout ||
			!slices.Contains(fresh.Profiles, profile) {
			return false
		}
		return publicationResourcesReady(fresh.ScratchDirectory, limits)
	})
}

func readPublicationInstallation(path string) (publicationInstallation, error) {
	var installation publicationInstallation
	f, err := os.Open(path) //nolint:gosec // the installation sets the qualification document path
	if err != nil {
		return installation, fmt.Errorf("open state publication qualification: %w", err)
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(io.LimitReader(f, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&installation); err != nil {
		return installation, fmt.Errorf("read state publication qualification: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return installation, errors.New("state publication qualification must be one document")
	}
	return installation, nil
}
