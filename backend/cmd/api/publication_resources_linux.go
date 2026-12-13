// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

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
	return publicationMemoryLimit(cgroup, string(process)) >= limits.MemoryBytes
}

func hasPublicationScratch(disk unix.Statfs_t, bytes int64) bool {
	if disk.Bsize <= 0 || bytes <= 0 {
		return false
	}
	blocks := 1 + uint64(bytes-1)/uint64(disk.Bsize) //nolint:gosec // The checks above make both operands nonnegative.
	return disk.Bavail >= blocks
}

// publicationMemoryLimit returns the most restrictive finite cgroup v2 limit
// visible from this process. A host whose controller imposes none has not
// demonstrated the enforceable memory budget needed for publication.
func publicationMemoryLimit(root *os.Root, process string) int64 {
	var scope string
	for line := range strings.SplitSeq(process, "\n") {
		if path, valid := strings.CutPrefix(line, "0::"); valid {
			scope = path
			break
		}
	}
	if !filepath.IsAbs(scope) || filepath.Clean(scope) != scope {
		return 0
	}
	relative := strings.TrimPrefix(scope, "/")
	if relative == "" {
		relative = "."
	}
	var limit int64
	for path := relative; ; path = filepath.Dir(path) {
		raw, err := root.ReadFile(filepath.Join(path, "memory.max"))
		if errors.Is(err, os.ErrNotExist) && path == "." {
			return limit
		}
		if err != nil {
			return 0
		}
		if value := strings.TrimSpace(string(raw)); value != "max" {
			imposed, err := strconv.ParseInt(value, 10, 64)
			if err != nil || imposed <= 0 {
				return 0
			}
			if limit == 0 || imposed < limit {
				limit = imposed
			}
		}
		if path == "." {
			return limit
		}
	}
}
