// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build !linux

package main

import "github.com/michielvha/stackweaver/core/services/state"

func publicationResourcesReady(_ string, _ state.PublicationBudget) bool { return false }
