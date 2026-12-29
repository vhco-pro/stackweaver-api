// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/audit/audittest"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

const (
	budgetPlatformPath = "/api/v2/admin/audit-events/actions/verify"
	budgetOrigin       = "http://localhost:5173"
	budgetBusy         = "too many verifications are running"
	budgetTimeout      = "the verification did not finish within its time budget"
)

// budgetFixture is a copy of the package's migrated audit template with an organization whose owner
// holds a browser session and a platform administrator who holds a platform:admin token.
type budgetFixture struct {
	af       *audittest.Fixture
	name     string
	dbEnv    map[string]string
	org      *models.Organization
	session  string // the owner's session cookie value
	adminTok string
	watcher  *gorm.DB // one superuser pool for every look at pg_locks
}

func newBudgetFixture(t *testing.T) *budgetFixture {
	t.Helper()
	af := audittest.New(t)
	name := af.CloneTemplate()
	db, err := af.Open(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	dsn, err := af.DSN(name, audittest.App)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	b := &budgetFixture{af: af, name: name, dbEnv: map[string]string{
		"DATABASE_HOST": u.Hostname(), "DATABASE_PORT": u.Port(), "DATABASE_USER": u.User.Username(),
		"DATABASE_PASSWORD": password, "DATABASE_NAME": strings.TrimPrefix(u.Path, "/"), "DATABASE_SSLMODE": "disable",
	}}
	sfx := uuid.NewString()[:8]
	b.org = &models.Organization{ID: uuid.New(), Name: "budget-" + sfx, Email: "budget-" + sfx + "@test.local"}
	owner := &models.User{ID: uuid.New(), ZitadelSubject: "budget-owner-" + sfx, Email: "owner-" + sfx + "@test.local"}
	admin := &models.User{ID: uuid.New(), ZitadelSubject: "budget-admin-" + sfx, Email: "admin-" + sfx + "@test.local"}
	owners := &models.Team{ID: uuid.New(), OrganizationID: b.org.ID, Name: "owners"}
	for _, obj := range []any{
		b.org, owner, admin, owners,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: b.org.ID, UserID: owner.ID},
		&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: owner.ID},
	} {
		if err := db.Create(obj).Error; err != nil {
			t.Fatalf("seed %T: %v", obj, err)
		}
	}
	users := repository.NewUserRepository(db)
	if _, err := users.SetPlatformAdmin(admin.ID, true, false); err != nil {
		t.Fatal(err)
	}
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	if _, b.adminTok, err = keys.CreateUserTokenWithScopes(admin.ID, "budget", nil, []string{"platform:admin"}); err != nil {
		t.Fatal(err)
	}
	ss := auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now)
	if b.session, _, err = ss.Start(&models.BrowserSession{UserID: owner.ID, ZitadelSubject: owner.ZitadelSubject, ZitadelSID: "sid-budget-" + sfx, Email: owner.Email}); err != nil {
		t.Fatal(err)
	}
	return b
}

// budgetServer is an API server the way main assembles it: the configuration from the API's loader,
// the pool from that configuration, and the router and server from newAPIServer, serving on a
// loopback port.
type budgetServer struct {
	base string
	db   *gorm.DB
}

func (b *budgetFixture) serve(t *testing.T, env map[string]string) *budgetServer {
	t.Helper()
	t.Setenv("CONFIG_PATH", "")
	// The loader ignores an empty value, so these fall back to the configuration's defaults.
	for _, k := range []string{"SERVER_WRITE_TIMEOUT", "DATABASE_MAX_OPEN_CONNS"} {
		t.Setenv(k, "")
	}
	for k, v := range b.dbEnv {
		t.Setenv(k, v)
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	config, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	db, err := repository.NewDatabase(config.Database)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if want := max(config.Database.MaxOpenConns, 0); pool.Stats().MaxOpenConnections != want {
		t.Fatalf("the pool's limit is %d, want %d from DATABASE_MAX_OPEN_CONNS", pool.Stats().MaxOpenConnections, want)
	}
	users := repository.NewUserRepository(db)
	authService := auth.NewService(users)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	authService.SetAPIKeyService(keys)
	authService.SetBrowserSessions(auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now))
	admins := platformadmin.NewService(users, authService, svcaudit.New(db), platformadmin.Config{})
	rs, err := loadRedisStartup()
	if err != nil {
		t.Fatal(err)
	}
	bypassStorageStartup(t)
	srv, _, redisClient, err := newAPIServer(t.Context(), config, db, nil, rs, routeServices{auth: authService, apiKey: keys, options: []v2routes.Option{v2routes.WithPlatformAdmin(admins)}})
	if err != nil {
		t.Fatal(err)
	}
	if redisClient != nil {
		t.Cleanup(func() { _ = redisClient.Close() })
	}
	if srv.WriteTimeout != config.Server.WriteTimeout {
		t.Fatalf("the server's write timeout is %s, want the configured %s", srv.WriteTimeout, config.Server.WriteTimeout)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = pool.Close() })
	return &budgetServer{base: "http://" + ln.Addr().String(), db: db}
}

type budgetResponse struct {
	code   int
	detail string
	took   time.Duration
}

// verifyOrg asks for the organization's verification as its owner, in a browser session.
func (s *budgetServer) verifyOrg(t *testing.T, b *budgetFixture) budgetResponse {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, s.base+"/api/v2/organizations/"+b.org.Name+"/audit-events/actions/verify", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: b.session})
	req.Header.Set("X-Stackweaver-CSRF", "1")
	req.Header.Set("Origin", budgetOrigin)
	return s.do(t, req)
}

// verifyPlatform asks for the platform chain's verification with the administrator's token.
func (s *budgetServer) verifyPlatform(t *testing.T, b *budgetFixture) budgetResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.base+budgetPlatformPath, nil)
	req.Header.Set("Authorization", "Bearer "+b.adminTok)
	return s.do(t, req)
}

// ordinary is an ordinary authenticated read.
func (s *budgetServer) ordinary(t *testing.T, b *budgetFixture) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, s.base+"/api/v2/organizations", nil)
	req.Header.Set("Authorization", "Bearer "+b.adminTok)
	return s.do(t, req).code
}

func (s *budgetServer) do(t *testing.T, req *http.Request) budgetResponse {
	t.Helper()
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", req.Method, req.URL.Path, err)
		return budgetResponse{}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	r := budgetResponse{code: resp.StatusCode, took: time.Since(start)}
	var doc struct {
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &doc) == nil && len(doc.Errors) == 1 {
		r.detail = doc.Errors[0].Detail
	}
	return r
}

// holdLock holds ACCESS EXCLUSIVE on audit_logs from a session of its own until release is called, so
// every verification waits on it.
func (b *budgetFixture) holdLock(t *testing.T) (release func()) {
	t.Helper()
	holder, err := b.af.Open(b.name, audittest.Superuser)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := holder.DB()
	if err != nil {
		t.Fatal(err)
	}
	var conn *sql.Conn
	var tx *sql.Tx
	var once sync.Once
	release = func() {
		once.Do(func() {
			if tx != nil {
				if err := tx.Rollback(); err != nil {
					t.Errorf("releasing the owned audit table lock: %v", err)
				}
			}
			if conn != nil {
				if err := conn.Close(); err != nil {
					t.Errorf("returning the audit lock connection: %v", err)
				}
			}
			if err := pool.Close(); err != nil {
				t.Errorf("closing the audit lock pool: %v", err)
			}
		})
	}
	// The watcher can stop the subtest before its normal release point.
	// Register ownership before checking out the holder connection.
	t.Cleanup(release)
	conn, err = pool.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tx, err = conn.BeginTx(context.Background(), &sql.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), `LOCK TABLE public.audit_logs IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	return release
}

// waiting is how many sessions wait for a lock on audit_logs: one per running verification.
func (b *budgetFixture) waiting(t *testing.T) int {
	t.Helper()
	if b.watcher == nil {
		watcher, err := b.af.Open(b.name, audittest.Superuser)
		if err != nil {
			t.Fatal(err)
		}
		pool, _ := watcher.DB()
		pool.SetMaxOpenConns(1)
		b.watcher = watcher
	}
	var n int
	if err := b.watcher.Raw(`SELECT count(*) FROM pg_locks
		WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
		  AND relation = 'public.audit_logs'::regclass AND NOT granted`).Scan(&n).Error; err != nil {
		t.Fatalf("inspect blocked audit locks: %v", err)
	}
	return n
}

func (b *budgetFixture) waitFor(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b.waiting(t) >= n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("fewer than %d verifications are waiting", n)
}

// start runs verifications in the background, alternating the organization and the platform route,
// and waits until each is waiting on the lock.
func (b *budgetFixture) start(t *testing.T, s *budgetServer, n int, wg *sync.WaitGroup) {
	t.Helper()
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				s.verifyOrg(t, b)
			} else {
				s.verifyPlatform(t, b)
			}
		}()
		b.waitFor(t, i+1)
	}
}

// TestAuditVerifyBudget proves AC-08's verification budget through the API's configuration loader and
// the server assembly main uses (audit feature 1a, D4 Verification budget): the deadline follows the
// configured write timeout, the two-verification cap is shared by both verify routes, and the pool
// size caps it further.
func TestAuditVerifyBudget(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping integration test")
	}
	t.Setenv("DEV_INSECURE_KEY", "1")
	b := newBudgetFixture(t)

	t.Run("the deadline follows the configured write timeout", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			write string
			after time.Duration
		}{
			{"default", "", 15 * time.Second},
			{"configured", "12s", 6 * time.Second},
			{"disabled", "0", 20 * time.Second},
		} {
			t.Run(c.name, func(t *testing.T) {
				s := b.serve(t, map[string]string{"SERVER_WRITE_TIMEOUT": c.write})
				type lockQuery struct {
					entered    time.Time
					deadline   time.Time
					entryErr   error
					queryErr   error
					contextErr error
				}
				observed := make(chan lockQuery, 1)
				isAuditLock := func(tx *gorm.DB) bool {
					return strings.HasSuffix(tx.Statement.SQL.String(), ".audit_chain_heads IN ACCESS SHARE MODE")
				}
				var query lockQuery
				raw := s.db.Callback().Raw()
				if err := raw.Before("gorm:raw").Register("audit:test_verify_lock_entry", func(tx *gorm.DB) {
					if isAuditLock(tx) {
						query.entered = time.Now()
						query.deadline, _ = tx.Statement.Context.Deadline()
						query.entryErr = tx.Statement.Context.Err()
					}
				}); err != nil {
					t.Fatal(err)
				}
				if err := raw.After("gorm:raw").Register("audit:test_verify_lock_result", func(tx *gorm.DB) {
					if isAuditLock(tx) {
						query.queryErr = tx.Error
						query.contextErr = tx.Statement.Context.Err()
						observed <- query
					}
				}); err != nil {
					t.Fatal(err)
				}
				release := b.holdLock(t)
				response := make(chan budgetResponse, 1)
				done := make(chan struct{})
				defer func() {
					release()
					<-done
				}()
				sent := time.Now()
				go func() {
					defer close(done)
					response <- s.verifyPlatform(t, b)
				}()
				b.waitFor(t, 1)
				r := <-response
				if r.code != http.StatusServiceUnavailable || r.detail != budgetTimeout {
					t.Errorf("verify: %d %q, want 503 %q", r.code, r.detail, budgetTimeout)
				}
				select {
				case query := <-observed:
					// The handler starts after the client sends and before it issues the lock.
					if query.entered.IsZero() || query.deadline.Before(sent.Add(c.after)) || query.deadline.After(query.entered.Add(c.after)) {
						t.Errorf("lock deadline = %v, want request handler start plus %v", query.deadline, c.after)
					}
					if query.entryErr != nil || !query.entered.Before(query.deadline) {
						t.Errorf("audit lock entered at %v with deadline %v and context error %v, want a live context",
							query.entered, query.deadline, query.entryErr)
					}
					if !errors.Is(query.queryErr, context.DeadlineExceeded) || !errors.Is(query.contextErr, context.DeadlineExceeded) {
						t.Errorf("lock completed with query error %v and context error %v, want DeadlineExceeded",
							query.queryErr, query.contextErr)
					}
				default:
					t.Fatal("verification did not issue the audit table lock")
				}
			})
		}
	})

	t.Run("two verifications, one on each route, make a third busy on either", func(t *testing.T) {
		s := b.serve(t, nil)
		release := b.holdLock(t)
		var wg sync.WaitGroup
		t.Cleanup(func() {
			release()
			wg.Wait()
		})
		b.start(t, s, 2, &wg)
		for label, verify := range map[string]func(*testing.T, *budgetFixture) budgetResponse{"organization": s.verifyOrg, "platform": s.verifyPlatform} {
			r := verify(t, b)
			if r.code != http.StatusServiceUnavailable || r.detail != budgetBusy {
				t.Errorf("a third verification on the %s route: %d %q, want 503 %q", label, r.code, r.detail, budgetBusy)
			}
			if r.took > 2*time.Second {
				t.Errorf("the busy answer on the %s route took %s", label, r.took)
			}
		}
		if n := b.waiting(t); n != 2 {
			t.Errorf("%d verifications wait on the lock after the busy requests, want 2: a busy request opened a verification", n)
		}
		if code := s.ordinary(t, b); code != http.StatusOK {
			t.Errorf("an ordinary request during two verifications: %d", code)
		}
		release()
		wg.Wait()
	})

	t.Run("pool sizes", func(t *testing.T) {
		for _, c := range []struct {
			conns   string
			running int
		}{{"2", 1}, {"0", 2}, {"-1", 2}} { // a pool of one is refused at startup (checkDatabasePool, #1212)
			// Each case is a subtest, so its server and pool close before the next opens.
			t.Run("DATABASE_MAX_OPEN_CONNS="+c.conns, func(t *testing.T) {
				s := b.serve(t, map[string]string{"DATABASE_MAX_OPEN_CONNS": c.conns})
				release := b.holdLock(t)
				var wg sync.WaitGroup
				t.Cleanup(func() {
					release()
					wg.Wait()
				})
				b.start(t, s, c.running, &wg)
				if r := s.verifyPlatform(t, b); r.code != http.StatusServiceUnavailable || r.detail != budgetBusy {
					t.Errorf("pool %s: verification %d: %d %q, want 503 %q", c.conns, c.running+1, r.code, r.detail, budgetBusy)
				}
				if n := b.waiting(t); n != c.running {
					t.Errorf("pool %s: %d verifications wait on the lock, want %d", c.conns, n, c.running)
				}
				if code := s.ordinary(t, b); code != http.StatusOK {
					t.Errorf("pool %s: an ordinary request: %d", c.conns, code)
				}
				release()
				wg.Wait()
			})
		}
	})
}
