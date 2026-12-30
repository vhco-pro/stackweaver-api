// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// The variables that turn a re-execution of this test binary into the API.
const (
	entryPointChild  = "AUDIT_ROLES_CHILD"
	entryPointDSN    = "AUDIT_ROLES_DSN"    // the superuser, for entryPointRevoke
	entryPointRevoke = "AUDIT_ROLES_REVOKE" // a statement run between the migration and the probe
)

// apiProcess is the API's own main, running in a process of its own.
type apiProcess struct {
	cmd  *exec.Cmd
	base string
	mu   sync.Mutex
	out  bytes.Buffer
	done chan error
}

func (p *apiProcess) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.Write(b)
}

func (p *apiProcess) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

// anyObjectStore answers every storage request with success, so the API's start check finds what it
// looks for and no test needs, or touches, the storage of a running stack.
func anyObjectStore(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://")
}

var apiListenAddress = regexp.MustCompile(`Server starting on (127\.0\.0\.1:[0-9]+)`)

// startAPI runs main with env on top of this process's environment and waits until it serves or ends.
// It returns nil and the output when the process exits before serving.
func startAPI(t *testing.T, env map[string]string) (*apiProcess, string) {
	t.Helper()
	p := &apiProcess{done: make(chan error, 1)}
	p.cmd = exec.CommandContext(context.Background(), os.Args[0], "-test.run", "^TestAuditRolesEntryPoint$", "-test.count=1") //nolint:gosec // re-executes this test binary
	p.cmd.Stdout, p.cmd.Stderr = p, p
	set := map[string]string{
		entryPointChild: "1", "SERVER_HOST": "127.0.0.1", "SERVER_PORT": "0", "DEV_INSECURE_KEY": "1",
		"DATABASE_USER": "", envMigrationUser: "", envMigrationPassword: "", "DATABASE_SCHEMA": "",
		// Keep dependencies on loopback. The version catalogue uses its built-in fallback.
		"REDIS_HOST": "127.0.0.1", "REDIS_PORT": "1", "ZITADEL_ISSUER": "http://127.0.0.1:1", "ZITADEL_INTERNAL_ADDR": "127.0.0.1:1",
		"STORAGE_BACKEND": "s3", "STORAGE_ENDPOINT": anyObjectStore(t), "STORAGE_BUCKET": "roles", "STORAGE_ACCESS_KEY": "test",
		"STORAGE_SECRET_KEY": "test-secret", "STORAGE_FORCE_PATH_STYLE": "true", "STORAGE_USE_SSL": "false",
		"TERRAFORM_DRIFT_DETECTION_ENABLED": "false", "TOFU_VERSION_INDEX_URL": "http://127.0.0.1:1",
	}
	for k, v := range env {
		set[k] = v
	}
	p.cmd.Env = os.Environ()
	for k, v := range set {
		p.cmd.Env = append(p.cmd.Env, k+"="+v)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	for deadline := time.Now().Add(3 * time.Minute); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		select {
		case err := <-p.done:
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Fatalf("the API ended without serving and without an error: %v\n%s", err, p.output())
			}
			return nil, p.output()
		default:
		}
		// Probe the port bound by this child after startup, including the Redis wait.
		if p.base == "" {
			address := apiListenAddress.FindStringSubmatch(p.output())
			if address == nil {
				continue
			}
			p.base = "http://" + address[1]
		}
		if code, _ := p.get("/livez", ""); code == http.StatusOK {
			return p, ""
		}
	}
	t.Fatalf("the API neither served nor ended:\n%s", p.output())
	return nil, ""
}

func (p *apiProcess) get(path, token string) (int, string) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, p.base+path, nil)
	if err != nil {
		return 0, err.Error()
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// stop sends the stop signal and waits for a clean end.
func (p *apiProcess) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-p.done:
		if err != nil {
			t.Fatalf("the API did not stop cleanly: %v\n%s", err, p.output())
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the API did not stop:\n%s", p.output())
	}
}

// protection reads the mode through the route, as a platform administrator.
func (p *apiProcess) protection(t *testing.T, db *gorm.DB) string {
	t.Helper()
	admin := &models.User{ID: uuid.New(), ZitadelSubject: "roles-" + uuid.NewString(), Email: uuid.NewString()[:8] + "@roles.test"}
	if err := db.Create(admin).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := repository.NewUserRepository(db).SetPlatformAdmin(admin.ID, true, false); err != nil {
		t.Fatal(err)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	_, token, err := keys.CreateUserTokenWithScopes(admin.ID, "roles", nil, []string{"platform:admin"})
	if err != nil {
		t.Fatal(err)
	}
	code, body := p.get("/api/v2/admin/audit-protection", token)
	var doc struct {
		Data struct {
			Attributes struct {
				Mode string `json:"mode"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); code != http.StatusOK || err != nil {
		t.Fatalf("the protection route answered %d %s (%v)\nAPI output:\n%s", code, body, err, p.output())
	}
	return doc.Data.Attributes.Mode
}

// setupAuditRolesAPI is a fresh two-role database with the API's environment for it and a superuser's handle.
func setupAuditRolesAPI(t *testing.T) (f *audittest.Fixture, name string, env map[string]string, db *gorm.DB) {
	t.Helper()
	f = audittest.New(t)
	name = f.TwoRoleDatabase(false)
	config, login := twoRoleConfig(t, f, name)
	db, err := f.Open(name, audittest.Superuser)
	if err != nil {
		t.Fatal(err)
	}
	return f, name, map[string]string{
		"DATABASE_HOST": config.Host, "DATABASE_PORT": strconv.Itoa(config.Port), "DATABASE_NAME": name, "DATABASE_SSLMODE": "disable",
		"DATABASE_USER": config.User, "DATABASE_PASSWORD": config.Password,
		envMigrationUser: login.user, envMigrationPassword: login.password,
	}, db
}

// TestAuditRolesEntryPoint proves AC-11 through the API's own main: which login gets the grants, unusual
// passwords, a first start that fails before and after its commit, a prepared audit schema, and a probe
// that fails. It also proves AC-10's answer while the API serves.
func TestAuditRolesEntryPoint(t *testing.T) {
	if os.Getenv(entryPointChild) != "" {
		if statement := os.Getenv(entryPointRevoke); statement != "" {
			onMigrated = func(*gorm.DB) {
				db, err := dbtest.Open(t, os.Getenv(entryPointDSN), &gorm.Config{})
				if err == nil {
					err = db.Exec(statement).Error
				}
				if err != nil {
					t.Fatal(err)
				}
				closePool(db)
			}
		}
		if os.Getenv(entryPointObserveSealing) == "1" {
			onMigrated = observeSealingShutdown(t)
		}
		main()
		return
	}
	t.Setenv("DEV_INSECURE_KEY", "1")

	twoRole := func(t *testing.T, env map[string]string, db *gorm.DB) *apiProcess {
		t.Helper()
		p, out := startAPI(t, env)
		if p == nil {
			t.Fatalf("the API did not serve:\n%s", out)
		}
		if mode := p.protection(t, db); mode != "two-role" {
			t.Fatalf("the route answers %q, want two-role", mode)
		}
		if !strings.Contains(p.output(), "audit protection is two-role") {
			t.Error("startup did not log two-role audit protection")
		}
		return p
	}
	refused := func(t *testing.T, env map[string]string, want ...string) {
		t.Helper()
		p, out := startAPI(t, env)
		if p != nil {
			t.Fatalf("the API serves:\n%s", p.output())
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Fatalf("the refusal does not name %q:\n%s", w, out)
			}
		}
		if strings.Contains(out, "Server starting on") {
			t.Fatalf("the listener opened before the refusal:\n%s", out)
		}
	}
	// auditObjects counts the audit tables, and the audit objects the runtime login has a grant on.
	auditObjects := func(t *testing.T, db *gorm.DB, runtime string) (tables, grants int64) {
		t.Helper()
		if err := db.Raw(`SELECT count(*) FROM pg_class WHERE relname IN ('audit_logs', 'audit_chain_heads', 'audit_schema_version')`).Scan(&tables).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Raw(`SELECT count(*) FROM (
			SELECT relacl AS acl FROM pg_class WHERE relname IN ('audit_logs', 'audit_chain_heads', 'audit_schema_version')
			UNION ALL SELECT proacl FROM pg_proc WHERE proname LIKE 'audit\_%') o, aclexplode(o.acl) a WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = ?)`, runtime).Scan(&grants).Error; err != nil {
			t.Fatal(err)
		}
		return tables, grants
	}

	t.Run("the runtime login from the configuration file, with unusual passwords", func(t *testing.T) {
		_, _, env, db := setupAuditRolesAPI(t)
		const runtimePassword, migrationPassword = `p a'ss"wo\rd`, `m "i'g\ ration`
		for login, password := range map[string]string{env["DATABASE_USER"]: runtimePassword, env[envMigrationUser]: migrationPassword} {
			if err := db.Exec(`DO $do$ BEGIN EXECUTE format('ALTER ROLE %I PASSWORD %L', '` + login + `', $pw$` + password + `$pw$); END $do$`).Error; err != nil {
				t.Fatal(err)
			}
		}
		file := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(file, []byte("database:\n  user: "+env["DATABASE_USER"]+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runtime := env["DATABASE_USER"]
		env["CONFIG_PATH"], env["DATABASE_USER"], env["DATABASE_PASSWORD"], env[envMigrationPassword] = file, "", runtimePassword, migrationPassword
		p := twoRole(t, env, db)
		if _, grants := auditObjects(t, db, runtime); grants == 0 {
			t.Error("the login from the configuration file has no grant on the audit objects")
		}
		// A grant removed while the API serves shows at its next start.
		if err := db.Exec(`REVOKE INSERT ON audit_logs FROM "` + runtime + `"`).Error; err != nil {
			t.Fatal(err)
		}
		if mode := p.protection(t, db); mode != "two-role" {
			t.Errorf("after a revoked grant the serving API answers %q", mode)
		}
		p.stop(t)
		refused(t, env, "INSERT", "audit_logs")
	})

	// The faults come from the database, so the API runs unchanged. The first fails a grant once the
	// audit tables exist, inside the transaction that made them; the second fails the publication of the
	// schema version, the first write after that transaction's commit.
	for _, tc := range []struct {
		label, tag, body string
		stands           bool
	}{
		{"before the audit step commits", "GRANT", `IF to_regclass('public.audit_schema_version') IS NOT NULL THEN RAISE EXCEPTION 'injected fault'; END IF;`, false},
		{"after the audit step committed", "CREATE TABLE", `IF to_regclass('public.schema_version') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'fault') THEN
			CREATE TRIGGER fault BEFORE INSERT OR UPDATE ON public.schema_version FOR EACH ROW EXECUTE FUNCTION faults.publish(); END IF;`, true},
	} {
		t.Run("a first start that fails "+tc.label, func(t *testing.T) {
			_, _, env, db := setupAuditRolesAPI(t)
			for _, statement := range []string{
				`CREATE SCHEMA faults`, `GRANT USAGE ON SCHEMA faults TO PUBLIC`,
				`CREATE FUNCTION faults.publish() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
					IF to_regclass('public.audit_schema_version') IS NOT NULL THEN RAISE EXCEPTION 'injected fault'; END IF; RETURN NEW; END $f$`,
				`CREATE FUNCTION faults.ddl() RETURNS event_trigger LANGUAGE plpgsql AS $f$ BEGIN ` + tc.body + ` END $f$`,
				`CREATE EVENT TRIGGER fault ON ddl_command_end WHEN TAG IN ('` + tc.tag + `') EXECUTE FUNCTION faults.ddl()`,
			} {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatal(err)
				}
			}
			refused(t, env, "injected fault")
			if tables, grants := auditObjects(t, db, env["DATABASE_USER"]); (tables == 3) != tc.stands || (tables == 0) == tc.stands || (grants > 0) != tc.stands {
				t.Fatalf("%d audit tables and %d grants stand", tables, grants)
			}
			for _, statement := range []string{`DROP EVENT TRIGGER fault`, `DROP SCHEMA faults CASCADE`} {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatal(err)
				}
			}
			twoRole(t, env, db).stop(t)
		})
	}

	t.Run("a runtime login that skips triggers by default", func(t *testing.T) {
		_, _, env, db := setupAuditRolesAPI(t)
		if err := db.Exec(`ALTER ROLE "` + env["DATABASE_USER"] + `" SET session_replication_role = replica`).Error; err != nil {
			t.Fatal(err)
		}
		refused(t, env, "session_replication_role")
		if tables, _ := auditObjects(t, db, env["DATABASE_USER"]); tables != 0 {
			t.Fatalf("the refused first start left %d audit tables", tables)
		}
	})

	t.Run("a prepared audit schema", func(t *testing.T) {
		f, name, env, db := setupAuditRolesAPI(t)
		if err := db.Exec(`CREATE SCHEMA audit_e AUTHORIZATION "` + env[envMigrationUser] + `"`).Error; err != nil {
			t.Fatal(err)
		}
		env["DATABASE_SCHEMA"] = "audit_e"
		p := twoRole(t, env, db)
		if err := audittest.InsertEvent(f, name, "audit_e", audittest.App, audittest.EventRow{Action: "update", ResourceType: "platform"}); err != nil {
			t.Fatalf("recording an event with the runtime login: %v", err)
		}
		v, err := audittest.Verify(f, name, "audit_e", audittest.App, "platform")
		if err != nil || v.Verdict != "intact" || v.CheckedThrough == 0 {
			t.Fatalf("verify: %+v %v", v, err)
		}
		p.stop(t)
	})

	t.Run("a prepared audit schema with another creator", func(t *testing.T) {
		_, name, env, db := setupAuditRolesAPI(t)
		other := name + "_other"
		for _, stmt := range []string{
			`CREATE SCHEMA audit_e AUTHORIZATION "` + env[envMigrationUser] + `"`,
			`GRANT CREATE ON SCHEMA audit_e TO "` + other + `"`,
		} {
			if err := db.Exec(stmt).Error; err != nil {
				t.Fatal(err)
			}
		}
		env["DATABASE_SCHEMA"] = "audit_e"
		refused(t, env, "CREATE", "audit_e", other)
	})

	t.Run("a probe that fails", func(t *testing.T) {
		f, name, env, _ := setupAuditRolesAPI(t)
		dsn, err := f.DSN(name, audittest.Superuser)
		if err != nil {
			t.Fatal(err)
		}
		env[entryPointDSN], env[entryPointRevoke] = dsn, `REVOKE SELECT ON audit_chain_heads FROM "`+env["DATABASE_USER"]+`"`
		refused(t, env, "probing the audit trail", "audit_chain_heads")
	})
}
