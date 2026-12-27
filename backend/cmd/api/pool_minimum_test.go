// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// minimumError is the refusal the server gives a pool below the minimum. It must name the variable
// and the real minimum: "needs at least 25 database connections" and "needs at least 20" must not
// pass for it.
var minimumError = regexp.MustCompile(`DATABASE_MAX_OPEN_CONNS.*needs at least 2 database connections$`)

func TestMinimumErrorPattern(t *testing.T) {
	for _, s := range []string{
		"DATABASE_MAX_OPEN_CONNS (database.max_open_conns) is 1; the API needs at least 2 database connections",
	} {
		if !minimumError.MatchString(s) {
			t.Errorf("the pattern rejects the correct message %q", s)
		}
	}
	for _, s := range []string{
		"DATABASE_MAX_OPEN_CONNS is 1; the API needs at least 25 database connections",
		"DATABASE_MAX_OPEN_CONNS is 1; the API needs at least 20 database connections",
		"DATABASE_MAX_OPEN_CONNS: pool too small",
	} {
		if minimumError.MatchString(s) {
			t.Errorf("the pattern accepts the wrong message %q", s)
		}
	}
}

// AC-05: the server refuses an effective pool size of 1, from the YAML file or the environment, and
// accepts 2 and 0 (no limit). The check reads the merged value, so the environment wins over YAML and
// an unparsable environment value leaves the YAML value in force.
func TestCheckDatabasePool(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string // max_open_conns in the config file; "" writes no file
		env     string // DATABASE_MAX_OPEN_CONNS; "" leaves it unset
		refused bool
		want    int
	}{
		{name: "env 1", env: "1", refused: true},
		{name: "yaml 1", yaml: "1", refused: true},
		{name: "yaml 1, env 2", yaml: "1", env: "2", want: 2},
		{name: "yaml 2, env 1", yaml: "2", env: "1", refused: true},
		{name: "yaml 1, env unparsable", yaml: "1", env: "abc", refused: true},
		{name: "env 2", env: "2", want: 2},
		{name: "env 0", env: "0", want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAddressEnv(t)
			t.Setenv("DATABASE_MAX_OPEN_CONNS", tc.env)
			dir := t.TempDir()
			inDir(t, dir)
			if tc.yaml != "" {
				path := filepath.Join(dir, "config.yaml")
				writeFile(t, path, "database:\n  max_open_conns: "+tc.yaml+"\n", 0o600)
				t.Setenv("CONFIG_PATH", path)
			}
			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loading the configuration: %v", err)
			}
			err = checkDatabasePool(cfg.Database)
			if tc.refused {
				if err == nil {
					t.Fatalf("an effective pool of %d was accepted", cfg.Database.MaxOpenConns)
				}
				if !minimumError.MatchString(err.Error()) {
					t.Fatalf("the refusal %q does not name DATABASE_MAX_OPEN_CONNS and the minimum of 2", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("an effective pool of %d was refused: %v", cfg.Database.MaxOpenConns, err)
			}
			if cfg.Database.MaxOpenConns != tc.want {
				t.Fatalf("the effective pool is %d, want %d", cfg.Database.MaxOpenConns, tc.want)
			}
		})
	}
}

// The pool keys backend/config/config.yaml documents are read: a pool size, an idle limit and a
// lifetime written in the file reach the configuration.
func TestConfigFilePoolKeysAreRead(t *testing.T) {
	clearAddressEnv(t)
	for _, k := range []string{"DATABASE_MAX_OPEN_CONNS", "DATABASE_MAX_IDLE_CONNS", "DATABASE_CONN_MAX_LIFETIME"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	inDir(t, dir)
	path := filepath.Join(dir, "config.yaml")
	writeFile(t, path, "database:\n  max_open_conns: 7\n  max_idle_conns: 3\n  conn_max_lifetime: 2m\n", 0o600)
	t.Setenv("CONFIG_PATH", path)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.MaxOpenConns != 7 || cfg.Database.MaxIdleConns != 3 || cfg.Database.ConnMaxLifetime != 2*time.Minute {
		t.Fatalf("the file's pool settings loaded as open %d, idle %d, lifetime %v; want 7, 3, 2m", cfg.Database.MaxOpenConns, cfg.Database.MaxIdleConns, cfg.Database.ConnMaxLifetime)
	}
}

// AC-05: main refuses the pool before it opens the database.
func TestMainChecksThePoolBeforeOpeningTheDatabase(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var checkAt, openAt token.Pos
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" {
			return true
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "checkDatabasePool" && checkAt == 0 {
				checkAt = call.Pos()
			}
			if isSelector(call.Fun, "repository", "OpenDatabase") && openAt == 0 {
				openAt = call.Pos()
			}
			return true
		})
		return false
	})
	if checkAt == 0 || openAt == 0 || checkAt > openAt {
		t.Fatalf("main calls checkDatabasePool at %v and repository.OpenDatabase at %v; want the check first", fset.Position(checkAt), fset.Position(openAt))
	}
}

// AC-05: the healthcheck command does not apply the minimum: with an otherwise valid configuration
// whose effective pool is 1, it still requests /readyz and reports the answer.
func TestHealthcheckProbesWithAPoolOfOne(t *testing.T) {
	clearAddressEnv(t)
	dir := t.TempDir()
	inDir(t, dir)
	var requests atomic.Int32
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			requests.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	})
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}}
	srv.Start()
	t.Cleanup(srv.Close)
	t.Setenv("SERVER_HOST", "127.0.0.1")
	t.Setenv("SERVER_PORT", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	t.Setenv("DATABASE_MAX_OPEN_CONNS", "1")
	code, stderr := runHealthcheckBinary(t, dir)
	if code != 0 {
		t.Errorf("exit %d with stderr %q, want 0", code, stderr)
	}
	if strings.Contains(stderr, "DATABASE_MAX_OPEN_CONNS") {
		t.Errorf("the healthcheck reported the pool: %q", stderr)
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("the test server recorded %d GET /readyz, want 1", n)
	}
}
