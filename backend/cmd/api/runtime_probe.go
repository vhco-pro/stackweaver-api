// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/models"
	"gorm.io/gorm"
)

// runtimeProbeDeadline bounds probeAuditAccess, the wait for its connection included.
const runtimeProbeDeadline = 5 * time.Second

// onMigrated, when set, runs in main between the migration and the probe. Only tests set it.
var onMigrated func(*gorm.DB)

// probeAuditAccess runs once after the migration, before the API listens: the login the API serves with
// reads the audit trail and may call its verifier. It proves access, not integrity, and its cost does not
// grow with the trail: "startup-probe" is outside the scopes the insert trigger can assign.
func probeAuditAccess(ctx context.Context, db *gorm.DB) error {
	ctx, cancel := context.WithTimeout(ctx, runtimeProbeDeadline)
	defer cancel()
	schema := models.AuditSchema()
	return db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, probe := range []struct {
			statement string
			args      []any
		}{
			{`SELECT version FROM ` + schema + `.audit_schema_version`, nil},
			{`SELECT seq FROM ` + schema + `.audit_chain_heads WHERE chain_scope = ?`, []any{coreaudit.ChainScope(nil)}},
			{`SELECT id FROM ` + schema + `.audit_logs LIMIT 1`, nil},
			{`SELECT verdict FROM ` + schema + `.audit_verify(?::varchar)`, []any{"startup-probe"}},
		} {
			if err := tx.Exec(probe.statement, probe.args...).Error; err != nil {
				return fmt.Errorf("probing the audit trail with the API's database login, %q: %w", probe.statement, err)
			}
		}
		return nil
	}, &sql.TxOptions{ReadOnly: true})
}
