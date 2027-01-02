// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/memlimit"
	"golang.org/x/sys/unix"
)

func TestPublicationReadinessRequiresEnforcedResources(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "parent", "api"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for path, limit := range map[string]string{"parent/memory.max": "2147483648", "parent/api/memory.max": "max"} {
		if err := root.WriteFile(path, []byte(limit), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const process = "0::/parent/api\n"
	if limit := memlimit.CgroupV2(root, process); limit != 2<<30 {
		t.Fatalf("cgroup budget ignored the effective parent limit: %d", limit)
	}
	if err := root.WriteFile("parent/api/memory.max", []byte("1073741824"), 0o600); err != nil {
		t.Fatal(err)
	}
	if limit := memlimit.CgroupV2(root, process); limit != 1<<30 {
		t.Fatalf("a reduced API limit did not reduce readiness: %d", limit)
	}
	for _, path := range []string{"parent/memory.max", "parent/api/memory.max"} {
		if err := root.WriteFile(path, []byte("max"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if memlimit.CgroupV2(root, process) != 0 || memlimit.CgroupV2(root, "0::/parent/../another") != 0 {
		t.Fatal("an unconstrained or invalid cgroup qualified for publication")
	}
	volume := unix.Statfs_t{Bsize: 4096, Bavail: 3}
	if !hasPublicationScratch(volume, 12288) || hasPublicationScratch(volume, 12289) {
		t.Fatal("scratch readiness did not reserve complete filesystem blocks")
	}
}
