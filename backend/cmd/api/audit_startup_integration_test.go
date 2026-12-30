// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	coreaudit "github.com/michielvha/stackweaver/core/audit"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const apiStartupCase = "AUDIT_API_STARTUP_CASE"

// shadowedDB opens dsn with an empty temporary audit_logs created on every pooled connection, so an
// unqualified audit name would land in the shadow instead of the configured schema.
func shadowedDB(t *testing.T, dsn string) *gorm.DB {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pool := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, `CREATE TEMP TABLE IF NOT EXISTS audit_logs (id uuid, action text, resource_type text, phase text, category text, created_at timestamptz)`)
		return err
	}))
	t.Cleanup(func() { _ = pool.Close() })
	db, err := dbtest.OpenDialector(t, postgres.New(postgres.Config{Conn: pool}), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func runAPISubprocess(t *testing.T, caseName string, env ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run", "^TestAuditAPIStartup$", "-test.count=1", "-test.v") //nolint:gosec // re-executes this test binary
	cmd.Env = append(append(os.Environ(), apiStartupCase+"="+caseName), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestAuditAPIStartup proves the API's part of AC-01 and AC-02 through its own startup function: the
// non-default schema with shadow tables, the missing and other-schema refusals, a bare database, the
// migrate command under a non-default schema and its refusal of the legacy rename, and a non-zero exit
// after a refused first start.
func TestAuditAPIStartup(t *testing.T) {
	// The migration reads the encryption key, as the API's start does; the re-executed cases inherit it.
	t.Setenv("DEV_INSECURE_KEY", "1")
	if c := os.Getenv(apiStartupCase); c != "" {
		runAPIStartupCase(t, c)
		return
	}

	t.Run("non-default schema absent from the search path, with shadows", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(true)
		if err := f.Exec(name, audittest.App, `CREATE SCHEMA audit_a`); err != nil {
			t.Fatal(err)
		}
		orgID, ownerID := uuid.New(), uuid.New()
		if err := audittest.SeedLegacy(f, name, "audit_a", audittest.LegacyShape{}, audittest.LegacyRow{OrganizationID: &orgID, UserID: &ownerID, Action: "create", ResourceType: "workspace"}); err != nil {
			t.Fatal(err)
		}
		dsn, _ := f.DSN(name, audittest.App)
		child, err := f.ChildEnv(name)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := runAPISubprocess(t, "schema-a", "AUDIT_TEST_DSN="+dsn, "AUDIT_TEST_DB="+name, "AUDIT_TEST_ORG="+orgID.String(), "AUDIT_TEST_OWNER="+ownerID.String(), child); err != nil || !strings.Contains(out, "--- PASS") {
			t.Fatalf("schema-a: %v\n%s", err, out)
		}
	})

	t.Run("a configured schema that does not exist", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(true)
		dsn, _ := f.DSN(name, audittest.App)
		if out, err := runAPISubprocess(t, "schema-missing", "AUDIT_TEST_DSN="+dsn); err != nil || !strings.Contains(out, "--- PASS") {
			t.Fatalf("schema-missing: %v\n%s", err, out)
		}
	})

	t.Run("an audit table in another schema", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(true)
		if err := f.Exec(name, audittest.App, `CREATE SCHEMA elsewhere`); err != nil {
			t.Fatal(err)
		}
		if err := audittest.SeedLegacy(f, name, "elsewhere", audittest.LegacyShape{}); err != nil {
			t.Fatal(err)
		}
		db, err := f.Open(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		if err := apiMigrate(db); err == nil || !strings.Contains(err.Error(), "elsewhere.audit_logs") {
			t.Fatalf("want a refusal naming elsewhere.audit_logs, got %v", err)
		}
	})

	t.Run("a bare database", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(false)
		if err := f.Exec(name, audittest.Superuser, `CREATE EXTENSION "uuid-ossp"`); err != nil {
			t.Fatal(err)
		}
		db, err := f.Open(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		if err := apiMigrate(db); err != nil {
			t.Fatalf("migrating: %v", err)
		}
		missing, err := models.MissingSchema(db)
		if err != nil || len(missing) != 0 {
			t.Fatalf("MissingSchema: %v %v", missing, err)
		}
	})

	t.Run("the migrate command under a non-default schema", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(true)
		if err := f.Exec(name, audittest.App, `CREATE SCHEMA audit_m`); err != nil {
			t.Fatal(err)
		}
		dsn, _ := f.DSN(name, audittest.App)
		// The second run is the next upgrade's pre-upgrade Job, against the trail the first one set up.
		for _, run := range []string{"first", "second"} {
			if out, err := runAPISubprocess(t, "migrate-schema-m", "AUDIT_TEST_DSN="+dsn); err != nil || !strings.Contains(out, "--- PASS") {
				t.Fatalf("%s migrate run: %v\n%s", run, err, out)
			}
		}
		db, err := f.Open(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		var inM, elsewhere int64
		db.Raw(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'audit_m' AND c.relname IN ('audit_logs', 'audit_chain_heads')`).Scan(&inM)
		db.Raw(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname <> 'audit_m' AND c.relname IN ('audit_logs', 'audit_chain_heads') AND c.relpersistence <> 't'`).Scan(&elsewhere)
		if inM != 2 || elsewhere != 0 {
			t.Fatalf("the migrate command set up %d audit tables in audit_m and %d elsewhere, want 2 and 0", inM, elsewhere)
		}
	})

	t.Run("the migrate command leaves the legacy rename to the API's start", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(true)
		if err := audittest.SeedLegacy(f, name, "public", audittest.LegacyShape{}); err != nil {
			t.Fatal(err)
		}
		// 5.141.2, the release before the audit trail in 5.142.0, published schema version 2.
		const previousVersion = 2
		if err := f.Exec(name, audittest.App, `CREATE TABLE public.schema_version (
			id smallint PRIMARY KEY CHECK (id = 1),
			version integer NOT NULL DEFAULT 0,
			in_progress_version integer NOT NULL DEFAULT 0,
			migrated_at timestamptz)`); err != nil {
			t.Fatal(err)
		}
		if err := f.Exec(name, audittest.App, `INSERT INTO public.schema_version
			(id, version, in_progress_version, migrated_at) VALUES (1, ?, ?, now())`, previousVersion, previousVersion); err != nil {
			t.Fatal(err)
		}
		dsn, _ := f.DSN(name, audittest.App)
		db, err := f.Open(name, audittest.App)
		if err != nil {
			t.Fatal(err)
		}
		before := catalogSnapshot(t, db)
		if out, err := runAPISubprocess(t, "migrate-refused-versioned", "AUDIT_TEST_DSN="+dsn, "AUDIT_TEST_WANT=api.migrationJob.enabled=false"); err != nil || !strings.Contains(out, "--- PASS") {
			t.Fatalf("the migrate run on the table from before the trail: %v\n%s", err, out)
		}
		published, inProgress, err := schema.RecordedVersion(t.Context(), db)
		if err != nil || published != previousVersion || inProgress != previousVersion {
			t.Fatalf("versions after refusal: published %d, in progress %d, error %v, want %d/%d",
				published, inProgress, err, previousVersion, previousVersion)
		}
		if after := catalogSnapshot(t, db); after != before {
			t.Fatalf("the refused migrate run changed the database:\nbefore %s\nafter  %s", before, after)
		}
		var n int64
		db.Raw(`SELECT count(*) FROM pg_class WHERE relname IN ('audit_logs_legacy', 'audit_chain_heads', 'audit_schema_version')`).Scan(&n)
		if n != 0 {
			t.Fatal("the refused migrate run renamed or created audit objects")
		}
		if err := apiMigrate(db); err != nil { // the API's own start renames it
			t.Fatalf("the API's start: %v", err)
		}
		if out, err := runAPISubprocess(t, "migrate-public", "AUDIT_TEST_DSN="+dsn); err != nil || !strings.Contains(out, "--- PASS") {
			t.Fatalf("a migrate run after the API's start: %v\n%s", err, out)
		}
	})

	// The migrate command's other refusals also come before it records anything, so the previous
	// release can still start: a trail in another schema than the configured one, and a pool of one.
	for _, c := range []struct{ label, want string }{
		{"the migrate command refuses a trail in another schema before it records anything", "elsewhere.audit_logs"},
		{"the migrate command refuses a one-connection pool before it opens it", "DATABASE_MAX_OPEN_CONNS"},
	} {
		t.Run(c.label, func(t *testing.T) {
			f := audittest.New(t)
			name := f.Database(true)
			if err := f.Exec(name, audittest.App, `CREATE SCHEMA elsewhere`); err != nil {
				t.Fatal(err)
			}
			if err := audittest.SeedLegacy(f, name, "elsewhere", audittest.LegacyShape{}); err != nil {
				t.Fatal(err)
			}
			dsn, _ := f.DSN(name, audittest.App)
			db, err := f.Open(name, audittest.App)
			if err != nil {
				t.Fatal(err)
			}
			env := []string{"AUDIT_TEST_DSN=" + dsn, "AUDIT_TEST_WANT=" + c.want}
			if c.want == "DATABASE_MAX_OPEN_CONNS" {
				env = append(env, "DATABASE_MAX_OPEN_CONNS=1")
			}
			before := catalogSnapshot(t, db)
			if out, err := runAPISubprocess(t, "migrate-refused", env...); err != nil || !strings.Contains(out, "--- PASS") {
				t.Fatalf("migrate run: %v\n%s", err, out)
			}
			if after := catalogSnapshot(t, db); after != before {
				t.Fatalf("the refused migrate run changed the database:\nbefore %s\nafter  %s", before, after)
			}
			var elsewhere int64
			db.Raw(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'elsewhere'`).Scan(&elsewhere)
			var legacy int64
			db.Raw(`SELECT count(*) FROM pg_class WHERE relname IN ('audit_logs_legacy', 'audit_chain_heads', 'audit_schema_version')`).Scan(&legacy)
			if legacy != 0 || elsewhere == 0 {
				t.Fatalf("the refused migrate run touched the trail: %d new audit relations, %d relations in elsewhere", legacy, elsewhere)
			}
		})
	}

	t.Run("a refused first start exits the API non-zero", func(t *testing.T) {
		f := audittest.New(t)
		name := f.Database(true)
		if err := audittest.SeedLegacy(f, name, "public", audittest.LegacyShape{IntegerColumns: []string{"organization_id"}}); err != nil {
			t.Fatal(err)
		}
		dsn, _ := f.DSN(name, audittest.App)
		out, err := runAPISubprocess(t, "main", "AUDIT_TEST_DSN="+dsn)
		var exit *exec.ExitError
		if err == nil || !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatalf("the API entry point did not exit non-zero: %v\n%s", err, out)
		}
		if !strings.Contains(out, "organization_id") {
			t.Fatalf("the exit does not name the refused column:\n%s", out)
		}
		db, _ := f.Open(name, audittest.App)
		var n int64
		db.Raw(`SELECT count(*) FROM pg_class WHERE relname IN ('audit_logs_legacy', 'audit_schema_version')`).Scan(&n)
		if n != 0 {
			t.Fatal("the refused first start committed")
		}
	})
}

func runAPIStartupCase(t *testing.T, c string) {
	dsn := os.Getenv("AUDIT_TEST_DSN")
	switch c {
	case "schema-a":
		if err := configureAuditSchema(repository.Config{Schema: "audit_a"}); err != nil {
			t.Fatal(err)
		}
		db := shadowedDB(t, dsn)
		if err := apiMigrate(db); err != nil {
			t.Fatalf("migrating: %v", err)
		}
		var sp string
		db.Raw(`SHOW search_path`).Scan(&sp)
		if strings.Contains(sp, "audit_a") {
			t.Fatalf("audit_a is on the search path: %s", sp)
		}
		_ = audittest.FromParent(t) // adopt the parent's database, which it drops
		org, owner := seedSchemaAOwner(t, db)
		// The production recorder, router and analytics read and write audit_a through the shadowed pool.
		if err := svcaudit.New(db).Record(context.Background(), svcaudit.ResourceEvent("update", "workspace", "ws-a", "a", nil, svcaudit.Scope{OrganizationID: &org.ID}, coreaudit.Meta{UserID: &owner.ID})); err != nil {
			t.Fatalf("record: %v", err)
		}
		v, err := models.VerifyAuditChain(context.Background(), db, "org:"+org.ID.String())
		if err != nil || v.Verdict != "intact" || v.CheckedThrough != 1 {
			t.Fatalf("verify: %+v %v", v, err)
		}
		listed, total := schemaARead(t, db, org, owner)
		if len(listed) != 2 || listed[0] == listed[1] || total != 2 {
			t.Fatalf("the organization's activity lists pre-chain %v and usage counts %d, want the new event and the legacy row, 2", listed, total)
		}
		var shadowRows int64
		if err := db.Raw(`SELECT count(*) FROM audit_logs`).Scan(&shadowRows).Error; err != nil || shadowRows != 0 {
			t.Fatalf("the shadow audit_logs holds %d rows (%v)", shadowRows, err)
		}
		var legacy int64
		db.Raw(`SELECT count(*) FROM audit_a.audit_logs_legacy`).Scan(&legacy)
		if legacy != 1 {
			t.Fatalf("the legacy table in audit_a holds %d rows", legacy)
		}
		missing, err := models.MissingSchema(db)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range missing {
			if strings.HasPrefix(m, "audit_a.") {
				t.Fatalf("MissingSchema reports %s", m)
			}
		}
	case "schema-missing":
		if err := configureAuditSchema(repository.Config{Schema: "not_created"}); err != nil {
			t.Fatal(err)
		}
		db := shadowedDB(t, dsn)
		if err := apiMigrate(db); err == nil || !strings.Contains(err.Error(), "not_created") {
			t.Fatalf("want a refusal naming not_created, got %v", err)
		}
	case "migrate-schema-m":
		setDatabaseEnv(t, dsn)
		t.Setenv("DATABASE_SCHEMA", "audit_m")
		var stderr strings.Builder
		if code := runMigrate(nil, &stderr); code != 0 {
			t.Fatalf("stackweaver-api migrate exited %d: %s", code, stderr.String())
		}
	case "migrate-refused", "migrate-refused-versioned":
		setDatabaseEnv(t, dsn)
		want := os.Getenv("AUDIT_TEST_WANT")
		var stderr strings.Builder
		var args []string
		if c == "migrate-refused-versioned" {
			args = []string{"--skip-unversioned"}
		}
		if code := runMigrate(args, &stderr); code != 1 || !strings.Contains(stderr.String(), want) {
			t.Fatalf("stackweaver-api migrate exited %d, want 1 naming %q: %s", code, want, stderr.String())
		}
	case "migrate-public":
		setDatabaseEnv(t, dsn)
		var stderr strings.Builder
		if code := runMigrate(nil, &stderr); code != 0 {
			t.Fatalf("stackweaver-api migrate exited %d: %s", code, stderr.String())
		}
	case "main":
		setDatabaseEnv(t, dsn)
		main() // exits non-zero through logger.Fatalf when the integrity step refuses
		t.Fatal("main returned")
	default:
		t.Fatalf("unknown case %q", c)
	}
}

// catalogSnapshot names every table and sequence in public and, when schema_version exists, its rows, so
// a run that records a version or creates any object shows as a difference.
func catalogSnapshot(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var rels string
	if err := db.Raw(`SELECT coalesce(string_agg(relname, ',' ORDER BY relname), '') FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'S')`).Scan(&rels).Error; err != nil {
		t.Fatal(err)
	}
	var versions string
	if strings.Contains(","+rels+",", ",schema_version,") {
		if err := db.Raw(`SELECT coalesce(string_agg(to_jsonb(v)::text, ';' ORDER BY to_jsonb(v)::text), '') FROM public.schema_version v`).Scan(&versions).Error; err != nil {
			t.Fatal(err)
		}
	}
	return rels + " | " + versions
}

// setDatabaseEnv points the API's configuration at dsn through its DATABASE_* variables.
func setDatabaseEnv(t *testing.T, dsn string) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	for k, v := range map[string]string{
		"DATABASE_HOST": u.Hostname(), "DATABASE_PORT": u.Port(), "DATABASE_USER": u.User.Username(),
		"DATABASE_PASSWORD": password, "DATABASE_NAME": strings.TrimPrefix(u.Path, "/"), "DATABASE_SSLMODE": "disable",
		"DEV_INSECURE_KEY": "1",
	} {
		t.Setenv(k, v)
	}
}

// seedSchemaAOwner creates the organization and owner the parent named, the owner in its owners team.
func seedSchemaAOwner(t *testing.T, db *gorm.DB) (*models.Organization, *models.User) {
	t.Helper()
	org := &models.Organization{ID: uuid.MustParse(os.Getenv("AUDIT_TEST_ORG")), Name: "schema-a", Email: "schema-a@test.local"}
	owner := &models.User{ID: uuid.MustParse(os.Getenv("AUDIT_TEST_OWNER")), ZitadelSubject: "schema-a-owner", Email: "owner@schema-a.test"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: org.ID, Name: "owners"}
	for _, obj := range []any{
		org, owner, owners,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	return org, owner
}

// schemaARead lists the organization's activity and reads its usage count through the router main
// assembles, as the owner's user token, and returns each listed row's pre-chain value and the count.
func schemaARead(t *testing.T, db *gorm.DB, org *models.Organization, owner *models.User) ([]bool, int64) {
	t.Helper()
	t.Setenv("DEV_INSECURE_KEY", "1")
	users := repository.NewUserRepository(db)
	authService := auth.NewService(users)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	authService.SetAPIKeyService(keys)
	_, tok, err := keys.CreateUserToken(owner.ID, "schema-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	admins := platformadmin.NewService(users, authService, svcaudit.New(db), platformadmin.Config{})
	rs, err := loadRedisStartup()
	if err != nil {
		t.Fatal(err)
	}
	bypassStorageStartup(t)
	srv, _, redisClient, err := newAPIServer(t.Context(), defaultConfig(), db, nil, rs, routeServices{auth: authService, apiKey: keys, options: []v2routes.Option{v2routes.WithPlatformAdmin(admins)}})
	if err != nil {
		t.Fatal(err)
	}
	if redisClient != nil {
		t.Cleanup(func() { _ = redisClient.Close() })
	}
	get := func(path string, into any) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
	}
	var list struct {
		Data []struct {
			Attributes struct {
				PreChain bool `json:"pre-chain"`
			} `json:"attributes"`
		} `json:"data"`
	}
	get("/api/v2/activities?organization_id="+org.ID.String(), &list)
	var preChain []bool
	for _, d := range list.Data {
		preChain = append(preChain, d.Attributes.PreChain)
	}
	var usage struct {
		Data struct {
			Attributes struct {
				Activity struct {
					Total int64 `json:"total"`
				} `json:"activity"`
			} `json:"attributes"`
		} `json:"data"`
	}
	get("/api/v2/organizations/"+org.Name+"/analytics", &usage)
	return preChain, usage.Data.Attributes.Activity.Total
}

// apiMigrate migrates db the way the API's start does: schema.Migrate, whose last step is the audit
// integrity step.
func apiMigrate(db *gorm.DB) error {
	return schema.Migrate(context.Background(), db, schema.Options{StateCrypto: encryptionkey.Process()})
}
