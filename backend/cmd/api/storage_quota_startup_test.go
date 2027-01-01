// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"os"
	"strings"
	"testing"
)

func TestStartupRefusesBadStorageQuota(t *testing.T) {
	t.Setenv("STORAGE_QUOTA", "lots")
	if err := configureStorageQuota(os.Getenv); err == nil || !strings.Contains(err.Error(), "STORAGE_QUOTA") {
		t.Fatalf("startup storage quota error = %v, want an error naming STORAGE_QUOTA", err)
	}
}
