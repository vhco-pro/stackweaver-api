// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/michielvha/stackweaver/backend/internal/api/tlstest"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// bypassStorageStartup isolates startup tests that exercise other dependencies.
func bypassStorageStartup(t *testing.T) {
	t.Helper()
	original := openStartupStorage
	t.Cleanup(func() { openStartupStorage = original })
	openStartupStorage = func(ctx context.Context, _ *gorm.DB, _ objectstore.Config, _ time.Duration) (storage.Client, error) {
		return nil, ctx.Err()
	}
}

func TestParseStartupWait(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"", 0, true},
		{"60s", time.Minute, true},
		{"0", 0, true},
		{"nope", 0, false},
		{"-1s", 0, false},
	} {
		got, err := parseStartupWait(tc.in)
		if tc.ok != (err == nil) || got != tc.want {
			t.Errorf("parseStartupWait(%q) = %s, %v", tc.in, got, err)
		}
		if err != nil && (err.Error() != "REDIS_STARTUP_WAIT: not a duration" || (tc.in != "" && strings.Contains(err.Error(), tc.in))) {
			t.Errorf("parseStartupWait(%q) error %q", tc.in, err)
		}
	}
}

// isolatedEnv is a minimal environment for a child process plus vars: nothing the parent's
// environment holds for Redis, PostgreSQL or the identity provider reaches it.
func isolatedEnv(vars map[string]string) []string {
	env := []string{}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "GOCOVERDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env
}

// runAPI runs the API binary in dir with env and returns its exit code and output.
func runAPI(t *testing.T, dir string, env []string) (int, string) {
	t.Helper()
	bin := apiBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin) //nolint:gosec // G204: runs the binary this test just built
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	default:
		t.Fatalf("running the API: %v\n%s", err, out)
		return -1, ""
	}
}

// TestRedisConfigError: each D1 syntax, combination and file case, and a malformed
// REDIS_STARTUP_WAIT, stops the API at startup, naming the variable and not its value, before it
// contacts the database.
func TestRedisConfigError(t *testing.T) {
	cases := tlstest.RedisConfigCases(t)
	cases = append(cases, tlstest.RedisCase{
		Name: "startup_wait_not_duration", Env: map[string]string{"REDIS_STARTUP_WAIT": "SECRET-nope"},
		Variable: "REDIS_STARTUP_WAIT", Secret: "SECRET",
	})
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			db := tlstest.NewListener(t)
			vars := map[string]string{"DATABASE_HOST": "127.0.0.1", "DATABASE_PORT": strconv.Itoa(db.Port())}
			for k, v := range tc.Env {
				vars[k] = v
			}
			code, out := runAPI(t, t.TempDir(), isolatedEnv(vars))
			if code == 0 {
				t.Fatalf("the API exited 0, want a refusal\n%s", out)
			}
			if !strings.Contains(out, tc.Variable+":") {
				t.Errorf("output does not name %s:\n%s", tc.Variable, out)
			}
			if strings.Contains(out, tc.Secret) {
				t.Errorf("output contains the rejected value:\n%s", out)
			}
			if n := db.Accepted(); n != 0 {
				t.Errorf("the database saw %d connection(s), want none", n)
			}
		})
	}
}

// routerChild is the API router served from a re-run of this test binary: buildRouter starts
// Redis work on context.Background() that would outlive a test which stops Redis, so the router
// lives in a process the test stops and reaps before it tears its fixtures down.
type routerChild struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	mu    sync.Mutex
	out   strings.Builder
	lines chan string
}

const childEnv = "API_ROUTER_CHILD"

// startRouterChild starts the child with vars on top of an isolated environment and waits until
// it prints marker. The child is stopped and reaped in cleanup.
func startRouterChild(t *testing.T, vars map[string]string) *routerChild {
	t.Helper()
	all := map[string]string{childEnv: "1", "DEV_INSECURE_KEY": "1", "GIN_MODE": "release", "STORAGE_BACKEND": "none"}
	for k, v := range vars {
		all[k] = v
	}
	cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestRouterChild$", "-test.count=1") //nolint:gosec // G204: os.Args[0] is this test binary
	cmd.Env = isolatedEnv(all)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("child stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("child stdout: %v", err)
	}
	cmd.Stderr = cmd.Stdout
	c := &routerChild{cmd: cmd, stdin: stdin, lines: make(chan string, 1024)}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the router child: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("router child output:\n%s", c.output())
		}
	})
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			c.mu.Lock()
			c.out.WriteString(line + "\n")
			c.mu.Unlock()
			c.lines <- line
		}
		close(c.lines)
	}()
	return c
}

func (c *routerChild) output() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.String()
}

// await waits for a line starting with prefix and returns the rest of it.
func (c *routerChild) await(t *testing.T, prefix string, d time.Duration) string {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case line, ok := <-c.lines:
			if !ok {
				t.Fatalf("the router child exited before %q:\n%s", prefix, c.output())
			}
			if rest, found := strings.CutPrefix(line, prefix); found {
				return strings.TrimSpace(rest)
			}
		case <-deadline:
			t.Fatalf("the router child printed no %q within %s:\n%s", prefix, d, c.output())
		}
	}
}

// awaitContaining waits for a line containing text.
func (c *routerChild) awaitContaining(t *testing.T, text string, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case line, ok := <-c.lines:
			if !ok {
				t.Fatalf("the router child exited before %q:\n%s", text, c.output())
			}
			if strings.Contains(line, text) {
				return
			}
		case <-deadline:
			t.Fatalf("the router child printed no %q within %s:\n%s", text, d, c.output())
		}
	}
}

func (c *routerChild) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(c.stdin, line+"\n"); err != nil {
		t.Fatalf("writing to the router child: %v", err)
	}
}

// TestRouterChild is the router child; it does nothing in a normal run. It prepares the Redis
// configuration as main does, prints PREPARED, waits for GO, builds the router with no database
// through buildRouter and serves it, printing WAIT and LISTEN lines, until its stdin closes.
func TestRouterChild(t *testing.T) {
	if os.Getenv(childEnv) != "1" {
		t.Skip("router child for the buildRouter tests")
	}
	rs, err := loadRedisStartup()
	if err != nil {
		fmt.Println("CONFIG_ERROR", err)
		return
	}
	in := bufio.NewScanner(os.Stdin)
	fmt.Println("PREPARED")
	if os.Getenv("API_ROUTER_CHILD_WAIT_GO") == "1" {
		in.Scan()
	}
	// As main does: a stop signal cancels the context the startup work runs on.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var calls int
	var windows []time.Duration
	var connected bool
	orig := waitForRedis
	waitForRedis = func(ctx context.Context, p queue.Prepared, window time.Duration) (*queue.RedisQueue, int, error) {
		calls++
		windows = append(windows, window)
		fmt.Println("STARTUP_WAIT_BEGAN", time.Now().UnixNano())
		q, failed, err := orig(ctx, p, window)
		connected = err == nil
		if err == nil && os.Getenv("API_ROUTER_CHILD_DROP_CLIENT") == "1" {
			// The broken variant: a successful wait whose client never reaches the routes.
			_ = q.Close()
			return nil, failed, nil
		}
		return q, failed, err
	}
	bypassStorageStartup(t)
	router, _, client, err := buildRouter(ctx, nil, nil, rs, routeServices{})
	if client != nil {
		defer func() { _ = client.Close() }()
	}
	if ctx.Err() != nil {
		// main stops here too: Stopped before serving.
		fmt.Println("STOPPED")
		stop()
		os.Exit(1) //nolint:gocritic // stop already ran; the exit status is what the test reads
	}
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("WAIT calls=%d windows=%v connected=%v\n", calls, windows, connected)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("LISTEN_ERROR", err)
		return
	}
	srv := &http.Server{Handler: router, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	fmt.Println("LISTEN", ln.Addr().String())
	for in.Scan() {
	}
	_ = srv.Close()
	if client != nil {
		_ = client.Close()
	}
}

// exchange posts a terraform login exchange for code and reports whether the router consumed it:
// a 400 invalid_grant from a route that read the code, and the key gone from mr.
func exchange(t *testing.T, addr string, mr *miniredis.Miniredis, code string) error {
	t.Helper()
	key := "oauth:authcode:" + code
	if err := mr.Set(key, "not-json"); err != nil {
		t.Fatalf("seeding %s: %v", key, err)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {"v"}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+addr+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("building the exchange request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("posting the exchange: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_grant") {
		return fmt.Errorf("exchange answered %d %s, want 400 invalid_grant", resp.StatusCode, body)
	}
	if mr.Exists(key) {
		return errors.New("the exchange did not consume the code")
	}
	return nil
}

// redisTLSFixture is the TLS environment of the core wiring case: a CA file, the server name
// redis.test (the certificate's only name), a client certificate and an ACL user.
type redisTLSFixture struct {
	ca                *tlstest.CA
	serverCfg         *tls.Config
	certFile, keyFile string
	env               map[string]string
	mu                sync.Mutex
	presented         []string // client certificate common names, per handshake
}

func newRedisTLSFixture(t *testing.T, addr string) *redisTLSFixture {
	t.Helper()
	f := &redisTLSFixture{ca: tlstest.NewCA(t, "redis-ca")}
	dir := t.TempDir()
	client := f.ca.Client(t, "prepared-client")
	f.certFile = tlstest.WriteFile(t, dir, "tls.crt", client.CertPEM)
	f.keyFile = tlstest.WriteFile(t, dir, "tls.key", client.KeyPEM)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("splitting %s: %v", addr, err)
	}
	f.env = map[string]string{
		"REDIS_HOST": host, "REDIS_PORT": port, "REDIS_TLS": "true",
		"REDIS_TLS_CA_FILE":     tlstest.WriteFile(t, dir, "ca.pem", f.ca.PEM),
		"REDIS_TLS_SERVER_NAME": "redis.test",
		"REDIS_TLS_CERT_FILE":   f.certFile, "REDIS_TLS_KEY_FILE": f.keyFile,
		"REDIS_USERNAME": "sw", "REDIS_TLS_PASSWORD": "SECRET-pw",
	}
	f.serverCfg = &tls.Config{
		Certificates: []tls.Certificate{f.ca.Server(t, "redis.test").TLS},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    f.ca.Pool(),
		MinVersion:   tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(cs.PeerCertificates) > 0 {
				f.presented = append(f.presented, cs.PeerCertificates[0].Subject.CommonName)
			}
			return nil
		},
	}
	return f
}

// swapClientFiles overwrites the client certificate and key with another valid pair.
func (f *redisTLSFixture) swapClientFiles(t *testing.T) {
	t.Helper()
	other := f.ca.Client(t, "swapped-client")
	if err := os.WriteFile(f.certFile, other.CertPEM, 0o600); err != nil {
		t.Fatalf("swapping the certificate: %v", err)
	}
	if err := os.WriteFile(f.keyFile, other.KeyPEM, 0o600); err != nil {
		t.Fatalf("swapping the key: %v", err)
	}
}

func (f *redisTLSFixture) handshakes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.presented...)
}

// startRedisAt starts a TLS miniredis on addr, retrying while the address is still being released.
func (f *redisTLSFixture) startRedisAt(t *testing.T, addr string) *miniredis.Miniredis {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mr := miniredis.NewMiniRedis()
		mr.RequireUserAuth("sw", "SECRET-pw")
		err := mr.StartAddrTLS(addr, f.serverCfg)
		if err == nil {
			t.Cleanup(mr.Close)
			return mr
		}
		if time.Now().After(deadline) {
			t.Fatalf("starting TLS miniredis on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// refusingListener accepts on a free loopback address and closes every connection at once, so a
// Redis attempt there fails; it reports the first accepted connection.
func refusingListener(t *testing.T) (net.Listener, <-chan struct{}) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	first := make(chan struct{})
	var once sync.Once
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			once.Do(func() { close(first) })
		}
	}()
	return ln, first
}

// lateRedis runs buildRouter in a child with a 5-second window against an address where Redis
// starts with TLS only after the first attempt failed, swapping the certificate files after the
// child prepared them. It returns the child's address, the Redis and the fixture.
func lateRedis(t *testing.T, extra map[string]string) (string, *miniredis.Miniredis, *redisTLSFixture) {
	t.Helper()
	ln, firstAttempt := refusingListener(t)
	addr := ln.Addr().String()
	f := newRedisTLSFixture(t, addr)
	vars := map[string]string{"REDIS_STARTUP_WAIT": "5s", "API_ROUTER_CHILD_WAIT_GO": "1"}
	for k, v := range f.env {
		vars[k] = v
	}
	for k, v := range extra {
		vars[k] = v
	}
	// The child's cleanup is registered after the fixtures', so it runs, and reaps the child, first.
	child := startRouterChild(t, vars)
	child.await(t, "PREPARED", 60*time.Second)
	f.swapClientFiles(t)
	child.send(t, "GO")
	select {
	case <-firstAttempt:
	case <-time.After(10 * time.Second):
		t.Fatal("the startup wait made no attempt")
	}
	_ = ln.Close()
	mr := f.startRedisAt(t, addr)
	return child.await(t, "LISTEN", 60*time.Second), mr, f
}

// TestBuildRouterLateRedis: a TLS Redis that comes up within the startup window serves the
// terraform login exchange through the verified client, which presents the certificate prepared
// before the files changed, and keeps serving it after Redis drops and comes back.
func TestBuildRouterLateRedis(t *testing.T) {
	t.Parallel()
	addr, mr, f := lateRedis(t, nil)
	if err := exchange(t, addr, mr, "late"); err != nil {
		t.Fatalf("exchange after a late Redis: %v", err)
	}
	for _, cn := range f.handshakes() {
		if cn != "prepared-client" {
			t.Errorf("a handshake presented %q, want the prepared certificate", cn)
		}
	}

	// Redis drops after the wait and comes back on the same address with TLS.
	redisAddr := mr.Addr()
	before := len(f.handshakes())
	if n := mr.CurrentConnectionCount(); n < 1 {
		t.Fatalf("Redis holds %d connections before it stops, want the exchange client's", n)
	}
	// Closing the server closes the client's original connection.
	mr.Close()
	restarted := f.startRedisAt(t, redisAddr)
	var err error
	for range 20 {
		if err = exchange(t, addr, restarted, "after-restart"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("exchange after Redis came back: %v", err)
	}
	if len(f.handshakes()) <= before {
		t.Error("the client did not reconnect to the restarted Redis")
	}
}

// TestBuildRouterLateRedisDetectsDroppedClient is the broken variant: a buildRouter that hands the
// routes nil after a successful wait loses the exchange, which the check above catches.
func TestBuildRouterLateRedisDetectsDroppedClient(t *testing.T) {
	t.Parallel()
	addr, mr, _ := lateRedis(t, map[string]string{"API_ROUTER_CHILD_DROP_CLIENT": "1"})
	if err := exchange(t, addr, mr, "dropped"); err == nil {
		t.Fatal("the exchange check passed with no client handed to the routes")
	}
}

// TestBuildRouterReportsCertificateRejection: under a 2-second window, a Redis whose certificate
// is untrusted on the first dial and that then stops answering makes buildRouter log one summary
// naming the certificate rejection, not a timeout.
func TestBuildRouterReportsCertificateRejection(t *testing.T) {
	t.Parallel()
	untrusted := tlstest.NewCA(t, "untrusted")
	bad := untrusted.Server(t, "redis.test").TLS
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		n := 0
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n++
			if n == 1 {
				go func() {
					tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{bad}, MinVersion: tls.VersionTLS12})
					_ = tc.HandshakeContext(context.Background())
					_ = c.Close()
				}()
				continue
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	f := newRedisTLSFixture(t, ln.Addr().String())
	vars := map[string]string{"REDIS_STARTUP_WAIT": "2s"}
	for k, v := range f.env {
		vars[k] = v
	}
	child := startRouterChild(t, vars)
	// The summary describes the startup check before any routes start using Redis.
	child.awaitContaining(t, "Redis startup wait", 60*time.Second)
	var summaries []string
	for _, line := range strings.Split(child.output(), "\n") {
		if strings.Contains(line, "Redis startup wait") {
			summaries = append(summaries, line)
		}
	}
	if len(summaries) != 1 {
		t.Fatalf("buildRouter logged %d startup summaries, want 1:\n%s", len(summaries), strings.Join(summaries, "\n"))
	}
	if !tlstest.CertFailure.MatchString(summaries[0]) || strings.Contains(summaries[0], "deadline exceeded") {
		t.Errorf("the summary does not name the certificate rejection: %s", summaries[0])
	}
	if strings.Contains(child.output(), "SECRET-pw") {
		t.Error("the child's output holds the Redis password")
	}
}

// TestMainRedisStepUnsetIsOneAttempt: with REDIS_STARTUP_WAIT unset, the exchange route's client
// gets one startup call with a zero window, which is one Redis attempt as before the wait.
func TestMainRedisStepUnsetIsOneAttempt(t *testing.T) {
	t.Parallel()
	ln, _ := refusingListener(t)
	t.Cleanup(func() { _ = ln.Close() })
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	child := startRouterChild(t, map[string]string{"REDIS_HOST": host, "REDIS_PORT": port})
	got := child.await(t, "WAIT", 120*time.Second)
	if !strings.HasPrefix(got, "calls=1 windows=[0s] connected=false") {
		t.Errorf("startup wait %q, want one call with a zero window", got)
	}
}

// TestBuildRouterLateRedisAtTheEdge (R-25 F-04): with a 6-second window, a TLS Redis that comes up
// 3 seconds before the window ends is still found, and its exchange is served. An attempt starts at
// least every 2 seconds, so 3 seconds leaves room for one more.
func TestBuildRouterLateRedisAtTheEdge(t *testing.T) {
	t.Parallel()
	ln, _ := refusingListener(t)
	addr := ln.Addr().String()
	f := newRedisTLSFixture(t, addr)
	vars := map[string]string{"REDIS_STARTUP_WAIT": "6s"}
	for k, v := range f.env {
		vars[k] = v
	}
	child := startRouterChild(t, vars)
	startNanos, err := strconv.ParseInt(child.await(t, "STARTUP_WAIT_BEGAN", 60*time.Second), 10, 64)
	if err != nil {
		t.Fatalf("reading the wait's start: %v", err)
	}
	upAt := time.Unix(0, startNanos).Add(3 * time.Second)
	time.Sleep(time.Until(upAt))
	_ = ln.Close()
	mr := f.startRedisAt(t, addr)
	if started := time.Since(time.Unix(0, startNanos)); started > 3500*time.Millisecond {
		t.Fatalf("Redis came up %s into the window, want about 3s; the edge is not tested", started)
	}
	listen := child.await(t, "LISTEN", 60*time.Second)
	if !strings.Contains(child.output(), "connected=true") {
		t.Fatalf("the wait did not find a Redis that came up 3 seconds before its end:\n%s", child.output())
	}
	if err := exchange(t, listen, mr, "edge"); err != nil {
		t.Fatalf("exchange after Redis came up at the edge: %v", err)
	}
}

// stallingTLSListener reads the start of each Redis command over TLS and never answers.
// It records when each connection was accepted.
type stallingTLSListener struct {
	ln       net.Listener
	mu       sync.Mutex
	accepted []time.Time
	commands chan struct{}
}

func newStallingTLSListener(t *testing.T) (*stallingTLSListener, *redisTLSFixture) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	s := &stallingTLSListener{ln: ln, commands: make(chan struct{})}
	f := newRedisTLSFixture(t, ln.Addr().String())
	var held []net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.accepted = append(s.accepted, time.Now())
			held = append(held, c)
			s.mu.Unlock()
			go func() {
				var firstByte [1]byte
				if _, err := io.ReadFull(tls.Server(c, f.serverCfg), firstByte[:]); err != nil {
					return
				}
				select {
				case s.commands <- struct{}{}:
				case <-t.Context().Done():
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	return s, f
}

func (s *stallingTLSListener) awaitCommands(t *testing.T, n int, d time.Duration) {
	t.Helper()
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	for i := range n {
		select {
		case <-s.commands:
		case <-deadline.C:
			t.Fatalf("the listener received %d Redis command(s) within %s, want %d", i, d, n)
		}
	}
}

func (s *stallingTLSListener) acceptedAfter(at time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.accepted {
		if a.After(at) {
			n++
		}
	}
	return n
}

// A stop signal ends the Redis startup wait with no further dial, even if the server never answers.
func TestBuildRouterStopsOnSignal(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		wait        string
		signalAfter int
	}{
		{name: "during_the_startup_wait", wait: "60s", signalAfter: 1},
		{name: "during_the_default_attempt", wait: "", signalAfter: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, f := newStallingTLSListener(t)
			vars := map[string]string{}
			for k, v := range f.env {
				vars[k] = v
			}
			if tc.wait != "" {
				vars["REDIS_STARTUP_WAIT"] = tc.wait
			}
			child := startRouterChild(t, vars)
			s.awaitCommands(t, tc.signalAfter, 60*time.Second)
			signalled := time.Now()
			if err := child.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatalf("signalling the child: %v", err)
			}
			exited := make(chan error, 1)
			go func() {
				// Wait only after the output pipe is drained, as os/exec requires.
				for range child.lines {
				}
				exited <- child.cmd.Wait()
			}()
			select {
			case err := <-exited:
				if took := time.Since(signalled); took > 2*time.Second {
					t.Errorf("the child exited %s after the signal, want within 2s", took)
				}
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
					t.Errorf("the child exited with %v, want a non-zero status", err)
				}
			case <-time.After(5 * time.Second):
				_ = child.cmd.Process.Kill()
				err := <-exited
				_ = err
				t.Fatalf("the child still ran 5s after the signal:\n%s", child.output())
			}
			if n := s.acceptedAfter(signalled); n != 0 {
				t.Errorf("the listener saw %d connection(s) after the signal, want none", n)
			}
			if !strings.Contains(child.output(), "STOPPED") {
				t.Errorf("the child did not stop before serving:\n%s", child.output())
			}
		})
	}
}

// A stalled Redis must not make route registration wait for each consumer in turn.
func TestRedisConsumersDegradeWithinDeadline(t *testing.T) {
	s, f := newStallingTLSListener(t)
	f.env["REDIS_STARTUP_WAIT"] = "100ms"
	child := startRouterChild(t, f.env)
	child.await(t, "STARTUP_WAIT_BEGAN", 60*time.Second)
	got := child.await(t, "WAIT", 2*time.Second)
	if got != "calls=1 windows=[100ms] connected=false" {
		t.Errorf("startup wait = %q, want one bounded call against the stalled Redis", got)
	}
	// WAIT is printed after router construction. Opening the test listener has its own allowance.
	child.await(t, "LISTEN", 60*time.Second)
	if s.acceptedAfter(time.Time{}) == 0 {
		t.Error("Redis did not see a connection attempt")
	}
}

func TestBuildRouterRecoversAfterRedisStartupWaitFails(t *testing.T) {
	ln, _ := refusingListener(t)
	t.Cleanup(func() { _ = ln.Close() })
	redisAddr := ln.Addr().String()
	f := newRedisTLSFixture(t, redisAddr)
	f.env["API_ROUTER_CHILD_WAIT_GO"] = "1"
	f.env["REDIS_STARTUP_WAIT"] = "0"
	child := startRouterChild(t, f.env)
	child.await(t, "PREPARED", 60*time.Second)
	f.swapClientFiles(t)
	child.send(t, "GO")
	addr := child.await(t, "LISTEN", 60*time.Second)
	_ = ln.Close()
	mr := f.startRedisAt(t, redisAddr)
	if err := exchange(t, addr, mr, "after-startup"); err != nil {
		t.Fatal(err)
	}
	handshakes := f.handshakes()
	if len(handshakes) == 0 {
		t.Fatal("Redis did not see a client certificate")
	}
	for _, cn := range handshakes {
		if cn != "prepared-client" {
			t.Errorf("a handshake presented %q, want the prepared certificate", cn)
		}
	}
}
