// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"go/ast"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/audit/audittest"
)

// addressEnv lists every variable the server and the healthcheck read for the listen address, so
// each case starts from a clean environment.
var addressEnv = []string{"CONFIG_PATH", "SERVER_HOST", "SERVER_PORT", "STACKWEAVER_ENV_FILE"}

func clearAddressEnv(t *testing.T) {
	t.Helper()
	for _, k := range addressEnv {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unsetting %s: %v", k, err)
		}
	}
}

// inDir runs the case from dir, so the implicit default path config/config.yaml is dir's.
func inDir(t *testing.T, dir string) {
	t.Helper()
	t.Chdir(dir)
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

var (
	// pkgDir is this package's directory, read before any test changes the working directory.
	pkgDir, _ = os.Getwd()
	buildOnce sync.Once
	binPath   string
	errBuild  error
)

// TestMain removes the directory apiBinary built into, so a run leaves nothing in the temp dir, and
// through audittest.Run drops the migrated audit template a test cloned.
func TestMain(m *testing.M) {
	code := audittest.Run(m)
	if binPath != "" {
		_ = os.RemoveAll(filepath.Dir(binPath))
	}
	os.Exit(code)
}

// apiBinary builds the API binary once per test run.
func apiBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sw-api-healthcheck-")
		if err != nil {
			errBuild = err
			return
		}
		binPath = filepath.Join(dir, "stackweaver-api")
		cmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, ".") //nolint:gosec // G204: builds this package into a test temp dir
		cmd.Dir = pkgDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			errBuild = errors.New(string(out))
		}
	})
	if errBuild != nil {
		t.Fatalf("building the API binary: %v", errBuild)
	}
	return binPath
}

// runHealthcheckBinary runs `stackweaver-api healthcheck` in dir with the test's environment.
func runHealthcheckBinary(t *testing.T, dir string) (int, string) {
	t.Helper()
	// Build before the deadline starts: the first caller builds the whole API,
	// which can take longer than the deadline on a loaded host.
	bin := apiBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "healthcheck") //nolint:gosec // G204: runs the binary this test just built
	cmd.Dir = dir
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stderr.String()
	default:
		t.Fatalf("running healthcheck: %v", err)
		return -1, ""
	}
}

// readyzListener serves code on /readyz and 404 elsewhere on a port of host the kernel picks, and
// returns that port. The listener stays open from the pick to the end of the test: a port released
// and bound again can be taken in between, and one free on loopback can be in use on the wildcard.
func readyzListener(t *testing.T, host string, code int) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatalf("listening on %s: %v", host, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}}
	srv.Start()
	t.Cleanup(srv.Close)
	return ln.Addr().(*net.TCPAddr).Port
}

func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	t.Fatal("this host has no non-loopback IPv4 address")
	return ""
}

func TestDefaultConfigurationAddresses(t *testing.T) {
	clearAddressEnv(t)
	inDir(t, t.TempDir())
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loading the default configuration: %v", err)
	}
	if got := serverListenAddr(cfg); got != "0.0.0.0:8022" {
		t.Errorf("listen address = %q, want 0.0.0.0:8022", got)
	}
	url, err := healthcheckURL(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if url != "http://127.0.0.1:8022/readyz" {
		t.Errorf("healthcheck URL = %q, want http://127.0.0.1:8022/readyz", url)
	}
}

// TestServerAndHealthcheckAgree configures each address form, checks the exact listen and dial
// strings against a listener bound where the server would listen, and runs the real binary against it.
func TestServerAndHealthcheckAgree(t *testing.T) {
	ip := nonLoopbackIPv4(t)
	cases := []struct {
		name       string
		setup      func(t *testing.T, dir string, port int)
		wantListen string // with %d for the port
		wantURL    string
	}{
		{"SERVER_PORT", func(t *testing.T, _ string, p int) {
			t.Setenv("SERVER_PORT", strconv.Itoa(p))
		}, "0.0.0.0:%d", "http://127.0.0.1:%d/readyz"},
		{"CONFIG_PATH file port", func(t *testing.T, dir string, p int) {
			path := filepath.Join(dir, "custom.yaml")
			writeFile(t, path, "server:\n  port: "+strconv.Itoa(p)+"\n", 0o600)
			t.Setenv("CONFIG_PATH", path)
		}, "0.0.0.0:%d", "http://127.0.0.1:%d/readyz"},
		{"non-loopback host", func(t *testing.T, _ string, p int) {
			t.Setenv("SERVER_HOST", ip)
			t.Setenv("SERVER_PORT", strconv.Itoa(p))
		}, ip + ":%d", "http://" + ip + ":%d/readyz"},
		{"IPv4 wildcard", func(t *testing.T, _ string, p int) {
			t.Setenv("SERVER_HOST", "0.0.0.0")
			t.Setenv("SERVER_PORT", strconv.Itoa(p))
		}, "0.0.0.0:%d", "http://127.0.0.1:%d/readyz"},
		{"bare IPv6 wildcard", func(t *testing.T, _ string, p int) {
			t.Setenv("SERVER_HOST", "::")
			t.Setenv("SERVER_PORT", strconv.Itoa(p))
		}, "[::]:%d", "http://[::1]:%d/readyz"},
		{"bracketed IPv6 wildcard", func(t *testing.T, _ string, p int) {
			t.Setenv("SERVER_HOST", "[::]")
			t.Setenv("SERVER_PORT", strconv.Itoa(p))
		}, "[::]:%d", "http://[::1]:%d/readyz"},
		{"bracketed IPv6 loopback", func(t *testing.T, _ string, p int) {
			t.Setenv("SERVER_HOST", "[::1]")
			t.Setenv("SERVER_PORT", strconv.Itoa(p))
		}, "[::1]:%d", "http://[::1]:%d/readyz"},
		{"empty host in the file", func(t *testing.T, dir string, p int) {
			writeFile(t, filepath.Join(dir, "config", "config.yaml"), "server:\n  host: \"\"\n  port: "+strconv.Itoa(p)+"\n", 0o600)
		}, "0.0.0.0:%d", "http://127.0.0.1:%d/readyz"},
		{"unparsable SERVER_PORT keeps the file port", func(t *testing.T, dir string, p int) {
			writeFile(t, filepath.Join(dir, "config", "config.yaml"), "server:\n  port: "+strconv.Itoa(p)+"\n", 0o600)
			t.Setenv("SERVER_PORT", "eighty")
		}, "0.0.0.0:%d", "http://127.0.0.1:%d/readyz"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAddressEnv(t)
			dir := t.TempDir()
			inDir(t, dir)
			host, _, err := net.SplitHostPort(strings.Replace(tc.wantListen, "%d", "0", 1))
			if err != nil {
				t.Fatal(err)
			}
			port := readyzListener(t, host, http.StatusOK)
			tc.setup(t, dir, port)

			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("loading configuration: %v", err)
			}
			listen := serverListenAddr(cfg)
			if want := strings.Replace(tc.wantListen, "%d", strconv.Itoa(port), 1); listen != want {
				t.Errorf("listen address = %q, want %q", listen, want)
			}
			url, err := healthcheckURL(cfg)
			if err != nil {
				t.Fatalf("healthcheck URL: %v", err)
			}
			if want := strings.Replace(tc.wantURL, "%d", strconv.Itoa(port), 1); url != want {
				t.Errorf("healthcheck URL = %q, want %q", url, want)
			}

			if code, stderr := runHealthcheckBinary(t, dir); code != 0 {
				t.Errorf("healthcheck against a ready listener: exit %d (%s), want 0", code, stderr)
			}
		})
	}
}

func TestHealthcheckFailsOnUnreadyListener(t *testing.T) {
	clearAddressEnv(t)
	dir := t.TempDir()
	inDir(t, dir)
	port := readyzListener(t, "0.0.0.0", http.StatusServiceUnavailable)
	t.Setenv("SERVER_PORT", strconv.Itoa(port))
	code, stderr := runHealthcheckBinary(t, dir)
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
	if !strings.HasPrefix(stderr, "healthcheck:") {
		t.Errorf("stderr = %q, want a healthcheck: line", stderr)
	}
}

func TestScopedIPv6URL(t *testing.T) {
	clearAddressEnv(t)
	inDir(t, t.TempDir())
	t.Setenv("SERVER_HOST", "fe80::1%eth0")
	t.Setenv("SERVER_PORT", "8022")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := serverListenAddr(cfg); got != "[fe80::1%eth0]:8022" {
		t.Errorf("listen address = %q, want [fe80::1%%eth0]:8022", got)
	}
	url, err := healthcheckURL(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if url != "http://[fe80::1%25eth0]:8022/readyz" {
		t.Errorf("healthcheck URL = %q, want http://[fe80::1%%25eth0]:8022/readyz", url)
	}
}

func TestPortZero(t *testing.T) {
	clearAddressEnv(t)
	dir := t.TempDir()
	inDir(t, dir)
	t.Setenv("SERVER_PORT", "0")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := serverListenAddr(cfg); got != "0.0.0.0:0" {
		t.Errorf("the server's listen address = %q, want 0.0.0.0:0", got)
	}
	code, stderr := runHealthcheckBinary(t, dir)
	if code != 1 || !strings.HasPrefix(stderr, "healthcheck:") {
		t.Errorf("port 0: exit %d (%q), want 1 with a healthcheck: line", code, stderr)
	}
}

// TestConfigurationFailures checks that each unusable configuration makes both the server's loader
// and the healthcheck command fail.
func TestConfigurationFailures(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"explicit CONFIG_PATH missing", func(t *testing.T, dir string) {
			t.Setenv("CONFIG_PATH", filepath.Join(dir, "missing.yaml"))
		}},
		{"explicit CONFIG_PATH without read permission", func(t *testing.T, dir string) {
			path := filepath.Join(dir, "locked.yaml")
			writeFile(t, path, "server:\n  port: 9000\n", 0o000)
			t.Setenv("CONFIG_PATH", path)
		}},
		{"explicit CONFIG_PATH is a directory", func(t *testing.T, dir string) {
			t.Setenv("CONFIG_PATH", dir)
		}},
		{"implicit default path is a directory", func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "config", "config.yaml"), 0o750); err != nil {
				t.Fatal(err)
			}
		}},
		{"malformed YAML", func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "config", "config.yaml"), "server: [port\n", 0o600)
		}},
	}
	if os.Geteuid() == 0 {
		t.Fatal("run these tests as a non-root user: root reads a file without read permission")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAddressEnv(t)
			dir := t.TempDir()
			inDir(t, dir)
			tc.setup(t, dir)
			if _, err := loadConfig(); err == nil {
				t.Error("the server's loader accepted the configuration")
			}
			code, stderr := runHealthcheckBinary(t, dir)
			if code != 1 || !strings.HasPrefix(stderr, "healthcheck:") {
				t.Errorf("exit %d (%q), want 1 with a healthcheck: line", code, stderr)
			}
		})
	}
}

// TestImplicitDefaultFallbacks checks that a missing or unreadable default file means defaults for
// both the server and the command, which then reaches a listener on SERVER_PORT.
func TestImplicitDefaultFallbacks(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"missing", func(*testing.T, string) {}},
		{"without read permission", func(t *testing.T, dir string) {
			writeFile(t, filepath.Join(dir, "config", "config.yaml"), "server:\n  port: 9000\n", 0o000)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearAddressEnv(t)
			dir := t.TempDir()
			inDir(t, dir)
			tc.setup(t, dir)
			cfg, err := loadConfig()
			if err != nil {
				t.Fatalf("the server's loader: %v", err)
			}
			if cfg.Server.Host != "0.0.0.0" || cfg.Server.Port != 8022 {
				t.Errorf("loaded %s:%d, want the defaults 0.0.0.0:8022", cfg.Server.Host, cfg.Server.Port)
			}
			port := readyzListener(t, "0.0.0.0", http.StatusOK)
			t.Setenv("SERVER_PORT", strconv.Itoa(port))
			if code, stderr := runHealthcheckBinary(t, dir); code != 0 {
				t.Errorf("exit %d (%s), want 0", code, stderr)
			}
		})
	}
}

func TestHealthcheckIgnoresTheCredentialsFile(t *testing.T) {
	clearAddressEnv(t)
	dir := t.TempDir()
	inDir(t, dir)
	port := readyzListener(t, "0.0.0.0", http.StatusOK)
	t.Setenv("SERVER_PORT", strconv.Itoa(port))
	t.Setenv("STACKWEAVER_ENV_FILE", filepath.Join(dir, "missing.env"))
	if code, stderr := runHealthcheckBinary(t, dir); code != 0 {
		t.Errorf("a missing credentials file changed the result: exit %d (%s), want 0", code, stderr)
	}
}

// identUses counts how often fn's body names name.
func identUses(fn *ast.FuncDecl, name string) int {
	n := 0
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && id.Name == name {
			n++
		}
		return true
	})
	return n
}

// databaseHandoffProblems checks how the API's two database handles reach the routes. main opens both
// over the one connector it prepared and hands them to newAPIServer, which hands them to buildRouter,
// and buildRouter passes its own database parameter as routes.SetupRoutes' first argument and its own
// probe parameter, the connection /readyz pings, as the second. Nothing else names the probe, apart
// from main closing it (TestProbeConnectionIsOnlyTheReadinessHandlers).
func databaseHandoffProblems(files map[string]*ast.File) []string {
	var problems []string
	mainFn := funcDecl(files, "main")
	if mainFn == nil {
		return []string{"main.go has no main function"}
	}
	var dbOpened, probeOpened, passedToBuildRouter bool
	ast.Inspect(mainFn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			call, ok := n.Rhs[0].(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			id, _ := n.Lhs[0].(*ast.Ident)
			over, _ := call.Args[1].(*ast.Ident)
			if id == nil || over == nil || over.Name != "connector" {
				return true
			}
			dbOpened = dbOpened || id.Name == "db" && isSelector(call.Fun, "repository", "OpenDatabase")
			probeOpened = probeOpened || id.Name == "probe" && isSelector(call.Fun, "repository", "OpenProbe")
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "newAPIServer" && len(n.Args) > 2 {
				if arg, ok := n.Args[2].(*ast.Ident); ok && arg.Name == "db" {
					passedToBuildRouter = true
				}
			}
		}
		return true
	})
	if !dbOpened || !passedToBuildRouter {
		problems = append(problems, "main must pass the db from repository.OpenDatabase on its connector to newAPIServer")
	}
	// Named where main opens it, passes it to newAPIServer and closes it.
	if !probeOpened || identUses(mainFn, "probe") != 3 {
		problems = append(problems, "main must open probe with repository.OpenProbe on its connector and only pass it to newAPIServer and close it")
	}
	// newAPIServer, the router and server assembly (audit feature 1a), hands its database on to
	// buildRouter.
	server := funcDecl(files, "newAPIServer")
	serverParam := ""
	if server != nil {
		for _, field := range server.Type.Params.List {
			if star, ok := field.Type.(*ast.StarExpr); ok && isSelector(star.X, "gorm", "DB") && len(field.Names) > 0 {
				serverParam = field.Names[0].Name
			}
		}
	}
	forwarded := false
	if serverParam != "" {
		ast.Inspect(server, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && len(call.Args) > 1 {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "buildRouter" {
					if arg, ok := call.Args[1].(*ast.Ident); ok && arg.Name == serverParam {
						forwarded = true
					}
				}
			}
			return true
		})
	}
	if !forwarded {
		problems = append(problems, "newAPIServer must pass its database parameter to buildRouter")
	}
	if server != nil && identUses(server, "probe") != 1 {
		problems = append(problems, "newAPIServer must name its probe parameter once, to pass it to buildRouter")
	}
	build := funcDecl(files, "buildRouter")
	param, probeParam := "", ""
	if build != nil {
		for _, field := range build.Type.Params.List {
			if len(field.Names) == 0 {
				continue
			}
			if star, ok := field.Type.(*ast.StarExpr); ok && isSelector(star.X, "gorm", "DB") {
				param = field.Names[0].Name
			}
			if isSelector(field.Type, "health", "Pinger") {
				probeParam = field.Names[0].Name
			}
		}
	}
	if param == "" || probeParam == "" {
		return append(problems, "buildRouter takes no database parameter or no probe parameter")
	}
	passed, probePassed := false, false
	ast.Inspect(build, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isSelector(call.Fun, "routes", "SetupRoutes") && len(call.Args) > 1 {
			if id, ok := call.Args[0].(*ast.Ident); ok && id.Name == param {
				passed = true
			}
			if id, ok := call.Args[1].(*ast.Ident); ok && id.Name == probeParam {
				probePassed = true
			}
		}
		return true
	})
	if !passed {
		problems = append(problems, "buildRouter must pass its database parameter as routes.SetupRoutes' first argument")
	}
	if !probePassed || identUses(build, probeParam) != 1 {
		problems = append(problems, "buildRouter must pass its probe parameter as routes.SetupRoutes' second argument and to nothing else")
	}
	return problems
}

func TestMainPassesItsDatabaseToTheRoutes(t *testing.T) {
	for _, p := range databaseHandoffProblems(parseSources(t, packageSources(t))) {
		t.Error(p)
	}
}

// TestDatabaseHandoffGuardCatchesVariants: the guard fails a main that hands newAPIServer another
// database, a newAPIServer that hands buildRouter another, and a buildRouter that hands the routes another
// database or probe.
func TestDatabaseHandoffGuardCatchesVariants(t *testing.T) {
	srcs := packageSources(t)
	otherDB := mutated(t, srcs, "main.go", "newAPIServer(ctx, config, db, probe", "newAPIServer(ctx, config, nil, probe")
	if len(databaseHandoffProblems(parseSources(t, otherDB))) == 0 {
		t.Error("the guard passed a main that gives newAPIServer a database other than OpenDatabase's")
	}
	innerDB := mutated(t, srcs, "main.go", "buildRouter(ctx, db, ", "buildRouter(ctx, nil, ")
	if len(databaseHandoffProblems(parseSources(t, innerDB))) == 0 {
		t.Error("the guard passed a newAPIServer that gives buildRouter another database")
	}
	otherArg := mutated(t, srcs, "redis_startup.go", "routes.SetupRoutes(database, probe", "routes.SetupRoutes(nil, probe")
	if len(databaseHandoffProblems(parseSources(t, otherArg))) == 0 {
		t.Error("the guard passed a buildRouter that gives routes.SetupRoutes another database")
	}
	otherProbe := mutated(t, srcs, "redis_startup.go", "routes.SetupRoutes(database, probe", "routes.SetupRoutes(database, nil")
	if len(databaseHandoffProblems(parseSources(t, otherProbe))) == 0 {
		t.Error("the guard passed a buildRouter that gives routes.SetupRoutes another probe connection")
	}
	for _, m := range []struct{ name, file, old, with string }{
		{"main that reads the files again for the probe", "main.go", "repository.OpenProbe(config.Database, connector)", "repository.OpenProbe(config.Database, other)"},
		{"main with a second user of the probe", "main.go", "	probe := repository.OpenProbe(config.Database, connector)\n", "	probe := repository.OpenProbe(config.Database, connector)\n	use(probe)\n"},
		{"newAPIServer with a second user of the probe", "main.go", "	router, ansibleServices, client, err := buildRouter(", "	use(probe)\n	router, ansibleServices, client, err := buildRouter("},
		{"buildRouter with a second user of the probe", "redis_startup.go", "	client, failed, err := waitForRedis(", "	use(probe)\n	client, failed, err := waitForRedis("},
	} {
		if len(databaseHandoffProblems(parseSources(t, mutated(t, srcs, m.file, m.old, m.with)))) == 0 {
			t.Errorf("the guard passed a %s", m.name)
		}
	}
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg && sel.Sel.Name == name
}
