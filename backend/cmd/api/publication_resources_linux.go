// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"os"
	"path/filepath"

	"github.com/michielvha/stackweaver/backend/internal/services/memlimit"
	"github.com/michielvha/stackweaver/core/services/state"
	"golang.org/x/sys/unix"
)

func publicationResourcesReady(scratch string, limits state.PublicationBudget) bool {
	if !filepath.IsAbs(scratch) || filepath.Clean(scratch) != scratch {
		return false
	}
	info, err := os.Stat(scratch)
	if err != nil || !info.IsDir() {
		return false
	}
	var disk unix.Statfs_t
	if err := unix.Statfs(scratch, &disk); err != nil || disk.Flags&unix.ST_RDONLY != 0 || !hasPublicationScratch(disk, limits.ScratchBytes) {
		return false
	}
	process, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return false
	}
	cgroup, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return false
	}
	defer func() { _ = cgroup.Close() }()
	// A host whose cgroup v2 controller imposes no limit has not demonstrated the enforceable memory
	// budget needed for publication.
	return memlimit.CgroupV2(cgroup, string(process)) >= limits.MemoryBytes
}

func hasPublicationScratch(disk unix.Statfs_t, bytes int64) bool {
	if disk.Bsize <= 0 || bytes <= 0 {
		return false
	}
	blocks := 1 + uint64(bytes-1)/uint64(disk.Bsize) //nolint:gosec // The checks above make both operands nonnegative.
	return disk.Bavail >= blocks
}
