// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/repository"
)

// metricsTestConfig loads the configuration as main does, with the main port chosen by the system
// and METRICS_ADDR set to addr.
func metricsTestConfig(t *testing.T, addr string) Config {
	t.Helper()
	for k, v := range map[string]string{
		"CONFIG_PATH": "", "SERVER_HOST": "127.0.0.1", "SERVER_PORT": "0", "METRICS_ADDR": addr,
		"STORAGE_BACKEND": "disabled", "DEV_INSECURE_KEY": "1", "REDIS_STARTUP_WAIT": "",
	} {
		t.Setenv(k, v)
	}
	config, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// testMetrics are the metrics main collects for config, over a request pool that connects to nothing.
func testMetrics(t *testing.T, config Config) *metrics.Metrics {
	t.Helper()
	db, err := repository.OpenDatabase(config.Database, idleConnector{})
	if err != nil {
		t.Fatal(err)
	}
	if pool, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = pool.Close() })
	}
	m, err := newMetrics(config, db, idleConnector{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeMetrics(m) })
	return m
}

// boundTestServers assembles and binds the API's servers as main does, without a database.
func boundTestServers(t *testing.T, config Config, m *metrics.Metrics) (*apiServers, error) {
	t.Helper()
	rs, err := loadRedisStartup()
	if err != nil {
		t.Fatal(err)
	}
	bypassStorageStartup(t)
	srv, _, redisClient, err := newAPIServer(t.Context(), config, nil, nil, rs, routeServices{metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	if redisClient != nil {
		t.Cleanup(func() { _ = redisClient.Close() })
	}
	return bindServers(t.Context(), srv, newMetricsServer(config, m))
}

func serveForTest(t *testing.T, s *apiServers) {
	t.Helper()
	s.serve(func(err error) { t.Errorf("serving: %v", err) })
	t.Cleanup(func() { _ = s.shutdown(time.Second) })
}

// get does not follow a redirect: one is an answer like another.
func get(t *testing.T, method string, addr net.Addr, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "http://"+addr.String()+path, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

// TestMetricsListener_ServesOnlyMetrics: the metrics are on their own address and nowhere else, and
// that address has nothing else.
func TestMetricsListener_ServesOnlyMetrics(t *testing.T) {
	config := metricsTestConfig(t, "127.0.0.1:0")
	servers, err := boundTestServers(t, config, testMetrics(t, config))
	if err != nil {
		t.Fatal(err)
	}
	serveForTest(t, servers)

	if status, _ := get(t, http.MethodGet, servers.listener.Addr(), "/nothing"); status != http.StatusNotFound {
		t.Errorf("an unknown path of the main port answered %d, want 404", status)
	}
	if status, body := get(t, http.MethodGet, servers.listener.Addr(), "/metrics"); status != http.StatusNotFound {
		t.Errorf("/metrics on the main port answered %d, want 404: %.200s", status, body)
	}

	at := servers.metricsListener.Addr()
	status, body := get(t, http.MethodGet, at, "/metrics")
	if status != http.StatusOK {
		t.Fatalf("/metrics answered %d: %.200s", status, body)
	}
	served := metricstest.Parse(t, strings.NewReader(body))
	if v, _ := served.Value("stackweaver_http_requests_total", "method", "GET", "route", "unmatched", "code", "404"); v != 2 {
		t.Errorf("the two requests of the main port are counted %v times, want 2", v)
	}
	if status, _ := get(t, http.MethodHead, at, "/metrics"); status != http.StatusOK {
		t.Errorf("HEAD /metrics answered %d, want 200", status)
	}
	if status, _ := get(t, http.MethodGet, at, "/metrics?name=x"); status != http.StatusOK {
		t.Errorf("/metrics with a query answered %d, want 200", status)
	}
	if status, _ := get(t, http.MethodPost, at, "/metrics"); status != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics answered %d, want 405", status)
	}
	for _, path := range []string{"/", "/metrics/", "//metrics", "/other/../metrics", "/./metrics", "/metrics/.", "/metric%73", "/metrics/x", "/METRICS", "/other", "/livez", "/debug/pprof/", "/api/v2/organizations"} {
		if status, _ := get(t, http.MethodGet, at, path); status != http.StatusNotFound {
			t.Errorf("%s on the metrics address answered %d, want 404", path, status)
		}
	}
	if s := servers.metrics; s.ReadHeaderTimeout != 5*time.Second || s.ReadTimeout != 10*time.Second || s.WriteTimeout != 15*time.Second || s.IdleTimeout != time.Minute {
		t.Errorf("the metrics server's timeouts are %s, %s, %s and %s", s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout)
	}
}

// TestMetricsListener_OffByDefault: without METRICS_ADDR there are no metrics to serve, no second
// address, and the main port runs the bare router.
func TestMetricsListener_OffByDefault(t *testing.T) {
	config := metricsTestConfig(t, "")
	m := testMetrics(t, config)
	if m != nil {
		t.Error("the API collects metrics without METRICS_ADDR")
	}
	servers, err := boundTestServers(t, config, m)
	if err != nil {
		t.Fatal(err)
	}
	serveForTest(t, servers)
	if servers.metrics != nil || servers.metricsListener != nil {
		t.Errorf("a metrics server on %v without METRICS_ADDR", servers.metricsListener)
	}
	if status, _ := get(t, http.MethodGet, servers.listener.Addr(), "/metrics"); status != http.StatusNotFound {
		t.Errorf("/metrics on the main port answered %d, want 404", status)
	}
}

// TestMetricsListener_OccupiedAddressStopsTheStart: the error names the variable, and the main
// address is given back without having served.
func TestMetricsListener_OccupiedAddressStopsTheStart(t *testing.T) {
	taken, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = taken.Close() })
	config := metricsTestConfig(t, taken.Addr().String())
	// A main port that is known before the start, so that the test can see it closed.
	free, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config.Server.Port = free.Addr().(*net.TCPAddr).Port //nolint:errcheck // a TCP listener's address
	_ = free.Close()

	servers, err := boundTestServers(t, config, testMetrics(t, config))
	if err == nil {
		_ = servers.shutdown(time.Second)
		t.Fatal("the API started although its metrics address is taken")
	}
	if !strings.Contains(err.Error(), "METRICS_ADDR") {
		t.Errorf("the error does not name METRICS_ADDR: %v", err)
	}
	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", serverListenAddr(config))
	if err == nil {
		_ = conn.Close()
		t.Error("the main address is open although the start failed")
	}
}

// TestMetricsListener_HeldScrapeEndsWithTheShutdown: a scraper that stops reading keeps the metrics
// server from draining, and the shutdown still ends when its budget does.
func TestMetricsListener_HeldScrapeEndsWithTheShutdown(t *testing.T) {
	config := metricsTestConfig(t, "127.0.0.1:0")
	m := testMetrics(t, config)
	// An exposition larger than what the sockets buffer, so that the answer waits for its reader.
	i := 0
	many := m.MeasureHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		metrics.KeepRoute(w, fmt.Sprintf("/%s/%d", strings.Repeat("long", 40), i))
	}))
	for i = range 5000 {
		many.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", http.NoBody))
	}
	servers, err := boundTestServers(t, config, m)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan time.Time, 1)
	scrape := servers.metrics.Handler
	servers.metrics.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { ended <- time.Now() }()
		scrape.ServeHTTP(w, r)
	})
	servers.serve(func(err error) { t.Errorf("serving: %v", err) })

	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", servers.metricsListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, "GET /metrics HTTP/1.1\r\nHost: metrics\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// The first bytes say that the answer has begun.
	if _, err := io.ReadFull(conn, make([]byte, 12)); err != nil {
		t.Fatal(err)
	}

	const budget = time.Second
	start := time.Now()
	if err := servers.shutdown(budget); err != nil {
		t.Errorf("a held scrape failed the API's shutdown: %v", err)
	}
	took := time.Since(start)
	if took < budget {
		t.Errorf("the shutdown took %s: the scrape was not held, so this proves nothing", took)
	}
	if took > budget+time.Second {
		t.Errorf("the shutdown took %s with a budget of %s", took, budget)
	}
	// Nothing reads yet, so only the shutdown can end the scrape; its write timeout is 15 seconds.
	select {
	case at := <-ended:
		if held := at.Sub(start); held < budget || held > budget+time.Second {
			t.Errorf("the scrape ended %s after the shutdown began, want it at the end of the budget of %s", held, budget)
		}
	case <-time.After(time.Second):
		t.Error("the scrape still runs a second after the shutdown returned")
	}
	// What the sockets had buffered is left, and then the connection is over, short of a whole answer.
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the connection of the scrape is still open after the shutdown")
	}
	if bytes.HasSuffix(rest, []byte("\r\n0\r\n\r\n")) {
		t.Error("the scrape was answered in full although the shutdown was over")
	}
	if _, err := new(net.Dialer).DialContext(t.Context(), "tcp", servers.metricsListener.Addr().String()); err == nil {
		t.Error("the metrics address is still open after the shutdown")
	}
}
