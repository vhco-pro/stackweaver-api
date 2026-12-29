// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// TestProbeAuditAccess proves AC-11's startup probe: it answers well within its deadline on a long trail,
// and names the statement the API's login may not run.
func TestProbeAuditAccess(t *testing.T) {
	t.Setenv("DEV_INSECURE_KEY", "1")
	f := audittest.New(t)
	name := f.TwoRoleDatabase(false)
	config, login := twoRoleConfig(t, f, name)
	db, err := repository.NewDatabase(config)
	if err != nil {
		t.Fatal(err)
	}
	defer closePool(db)
	if err := migrateDatabase(t.Context(), db, config, login, schema.Options{}); err != nil {
		t.Fatal(err)
	}
	// One statement per event, for the chain's trigger, and a commit now and then: every event updates
	// the chain's head, whose old versions slow down the transaction that made them.
	if err := f.Exec(name, audittest.App, `DO $$ BEGIN FOR i IN 1..100000 LOOP
		INSERT INTO audit_logs (organization_id, action, resource_type, category, phase) VALUES ('00000000-0000-0000-0000-000000000000', 'probe', 'test', 'resource', 'event');
		IF i % 500 = 0 THEN COMMIT; END IF;
	END LOOP; END $$`); err != nil {
		t.Fatal(err)
	}
	var head int64
	if err := db.Raw(`SELECT seq FROM public.audit_chain_heads WHERE chain_scope = 'org:00000000-0000-0000-0000-000000000000'`).Scan(&head).Error; err != nil || head != 100000 {
		t.Fatalf("the zero-UUID chain has head %d, want 100000 (%v)", head, err)
	}
	var verifierCalls int
	if err := db.Callback().Raw().Before("gorm:raw").Register("test:probe_scope", func(tx *gorm.DB) {
		if !strings.Contains(tx.Statement.SQL.String(), ".audit_verify(") {
			return
		}
		verifierCalls++
		if len(tx.Statement.Vars) != 1 {
			t.Errorf("the probe must bind one scope, got %v", tx.Statement.Vars)
			return
		}
		scope, ok := tx.Statement.Vars[0].(string)
		if !ok || scope == "platform" || strings.HasPrefix(scope, "org:") {
			t.Errorf("the probe can scan a populated scope: %q", scope)
		}
	}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := probeAuditAccess(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	if verifierCalls != 1 {
		t.Fatalf("the probe called the verifier %d times, want one", verifierCalls)
	}
	t.Logf("the probe took %v on 100,000 events", took)
	if took > runtimeProbeDeadline {
		t.Errorf("the probe took %v, more than its deadline", took)
	}

	for object, privilege := range map[string]string{
		"audit_schema_version": "SELECT ON audit_schema_version", "audit_chain_heads": "SELECT ON audit_chain_heads",
		"audit_logs": "SELECT ON audit_logs", "audit_verify": "EXECUTE ON FUNCTION audit_verify",
	} {
		if err := f.Exec(name, audittest.Migration, `REVOKE `+privilege+` FROM "`+config.User+`"`); err != nil {
			t.Fatal(err)
		}
		if err := probeAuditAccess(t.Context(), db); err == nil || !strings.Contains(err.Error(), "."+object) {
			t.Errorf("without %s the probe answered %v, want an error naming %s", privilege, err, object)
		}
		if err := f.Exec(name, audittest.Migration, `GRANT `+privilege+` TO "`+config.User+`"`); err != nil {
			t.Fatal(err)
		}
	}
	if err := probeAuditAccess(t.Context(), db); err != nil {
		t.Errorf("with every privilege granted back: %v", err)
	}
}
