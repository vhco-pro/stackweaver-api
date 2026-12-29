// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"context"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/health"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/repository"
)

// countingConnector counts the connections it opens.
type countingConnector struct {
	driver.Connector
	opened atomic.Int64
}

func (c *countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err == nil {
		c.opened.Add(1)
	}
	return conn, err
}

var pathParam = regexp.MustCompile(`[:*][^/]+`)

// routeGroup is the part of a route's path that names its group: the segment after /api/v2, or the
// first segment of a root route.
func routeGroup(path string) string {
	rest, prefix := path, "/"
	if after, ok := strings.CutPrefix(path, "/api/v2/"); ok {
		rest, prefix = after, "/api/v2/"
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	return prefix + first
}

// TestProbeConnectionIsOnlyTheReadinessHandlers builds the server as main does and calls one route of
// every group. Only /readyz opens a connection from the probe's connector, and it opens one.
func TestProbeConnectionIsOnlyTheReadinessHandlers(t *testing.T) {
	b := newBudgetFixture(t)
	for k, v := range b.dbEnv {
		t.Setenv(k, v)
	}
	for k, v := range map[string]string{
		"CONFIG_PATH": "", "SERVER_WRITE_TIMEOUT": "", "DATABASE_MAX_OPEN_CONNS": "",
		"DEV_INSECURE_KEY": "1", "RATE_LIMIT_RPS": "100000", "RATE_LIMIT_BURST": "100000",
	} {
		t.Setenv(k, v)
	}
	// /readyz also waits for object storage, so the server needs one that answers.
	store := httptest.NewServer(&fakeBucket{objects: map[string][]byte{}})
	t.Cleanup(store.Close)
	useStorageAt(t, strings.TrimPrefix(store.URL, "http://"))
	config, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}

	connector, err := repository.Connector(config.Database)
	if err != nil {
		t.Fatal(err)
	}
	probe := &countingConnector{Connector: connector}
	handle := repository.OpenProbe(config.Database, probe)
	t.Cleanup(func() { _ = handle.Close() })
	if n := probe.opened.Load(); n != 0 {
		t.Errorf("opening the handle connected: %d connections, want none before the first ping", n)
	}

	db, err := repository.OpenDatabase(config.Database, connector)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = requests.Close() })
	users := repository.NewUserRepository(db)
	authService := auth.NewService(users)
	keys := apikey.NewService(repository.NewAPIKeyRepository(db), repository.NewOrganizationRepository(db), repository.NewProjectRepository(db), repository.NewTeamRepository(db))
	authService.SetAPIKeyService(keys)
	authService.SetBrowserSessions(auth.NewSessions(repository.NewBrowserSessionRepository(db), auth.DefaultSessionLimits, time.Now))
	zitadel := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(zitadel.Close)
	proxy := handlers.NewAuthProxy(handlers.AuthProxyConfig{ZitadelIssuer: zitadel.URL, ZitadelInternalURL: zitadel.URL})
	t.Cleanup(proxy.StopDecoyOrgIDsSweeper)
	t.Cleanup(proxy.LoginNameLimiter.Stop)
	admins := platformadmin.NewService(users, authService, svcaudit.New(db), platformadmin.Config{})
	rs, err := loadRedisStartup()
	if err != nil {
		t.Fatal(err)
	}
	srv, _, redisClient := newAPIServer(t.Context(), config, db, handle, rs, routeServices{
		auth: authService, apiKey: keys, authProxy: proxy, options: []v2routes.Option{v2routes.WithPlatformAdmin(admins)},
	})
	if redisClient != nil {
		t.Cleanup(func() { _ = redisClient.Close() })
	}
	engine, ok := srv.Handler.(*gin.Engine)
	if !ok {
		t.Fatalf("the server's handler is a %T, want the router", srv.Handler)
	}

	// One route per group, a read where the group has one.
	routes := map[string]gin.RouteInfo{}
	for _, r := range engine.Routes() {
		group := routeGroup(r.Path)
		if chosen, ok := routes[group]; group != "/readyz" && (!ok || chosen.Method != http.MethodGet && r.Method == http.MethodGet) {
			routes[group] = r
		}
	}
	for _, group := range []string{"/health", "/livez", "/auth", "/api/v2/organizations", "/api/v2/workspaces", "/api/v2/runner"} {
		if _, ok := routes[group]; !ok {
			t.Errorf("no route of the group %s is registered", group)
		}
	}
	call := func(method, path string) int {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		req := httptest.NewRequestWithContext(ctx, method, path, http.NoBody)
		req.Header.Set("Authorization", "Bearer "+b.adminTok)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		return w.Code
	}
	for group, r := range routes {
		path := pathParam.ReplaceAllString(r.Path, uuid.NewString())
		code := call(r.Method, path)
		if n := probe.opened.Load(); n != 0 {
			t.Fatalf("%s %s (group %s, answered %d) opened %d connections of the probe, want 0", r.Method, r.Path, group, code, n)
		}
	}
	t.Logf("called one route of each of %d groups", len(routes))
	if requests.Stats().OpenConnections == 0 {
		t.Error("the calls opened no connection of the request pool, so they prove nothing about the probe's")
	}

	for i := range 2 {
		if i > 0 {
			time.Sleep(health.ReadinessResultLifetime + 50*time.Millisecond)
		}
		if code := call(http.MethodGet, "/readyz"); code != http.StatusOK {
			t.Errorf("/readyz answered %d, want 200", code)
		}
		if n := probe.opened.Load(); n != 1 {
			t.Errorf("after %d pings the probe has opened %d connections, want 1", i+1, n)
		}
	}

	// The limit of the handle the server was built with, which its one connection identifies.
	if s := handle.Stats(); s.MaxOpenConnections != 1 || s.OpenConnections != 1 {
		t.Errorf("the probe's handle has %d of at most %d connections open, want 1 of 1", s.OpenConnections, s.MaxOpenConnections)
	}
	if err := handle.Close(); err != nil {
		t.Errorf("closing the probe's handle: %v", err)
	}
	time.Sleep(health.ReadinessResultLifetime + 50*time.Millisecond)
	if code := call(http.MethodGet, "/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("/readyz on the closed handle answered %d, want 503", code)
	}
}
