// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/api/metrics/metricstest"
	"github.com/michielvha/stackweaver/core/repository"
)

// idleConnector opens connections that connect to nothing and run no statement.
type idleConnector struct{}

func (idleConnector) Connect(context.Context) (driver.Conn, error) { return idleConn{}, nil }
func (idleConnector) Driver() driver.Driver                        { return nil }

type idleConn struct{}

var errIdle = errors.New("this connection runs no statement")

func (idleConn) Prepare(string) (driver.Stmt, error) { return nil, errIdle }
func (idleConn) Begin() (driver.Tx, error)           { return nil, errIdle }
func (idleConn) Close() error                        { return nil }

// TestMetricsListener_DescribesTheRequestPool: go_sql_* is about the pool that serves requests, so
// the connections held of it are the ones a scrape reports.
func TestMetricsListener_DescribesTheRequestPool(t *testing.T) {
	config := metricsTestConfig(t, "127.0.0.1:0")
	db, err := repository.OpenDatabase(config.Database, idleConnector{})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	m, err := newMetrics(config, db, idleConnector{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeMetrics(m) })
	servers, err := boundTestServers(t, config, m)
	if err != nil {
		t.Fatal(err)
	}
	serveForTest(t, servers)
	scraped := func(name string) float64 {
		t.Helper()
		_, body := get(t, http.MethodGet, servers.metricsListener.Addr(), "/metrics")
		v, ok := metricstest.Parse(t, strings.NewReader(body)).Value(name, "db_name", "main")
		if !ok {
			t.Fatalf("%s{db_name=\"main\"} is not served", name)
		}
		return v
	}

	// The gauges from the database are wired, and their connections are not the pool's.
	open := scraped("go_sql_open_connections")
	_, body := get(t, http.MethodGet, servers.metricsListener.Addr(), "/metrics")
	if got := metricstest.Parse(t, strings.NewReader(body)).Gauges("stackweaver_metrics_collect_success"); len(got) != 2 {
		t.Errorf("the collectors that report are %v, want work and launchers", got)
	}
	if v := scraped("go_sql_open_connections"); v != open {
		t.Errorf("a scrape changed the request pool from %v to %v open connections", open, v)
	}

	held := make([]*sql.Conn, 3)
	for i := range held {
		if held[i], err = pool.Conn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if v := scraped("go_sql_in_use_connections"); v != 3 {
		t.Errorf("go_sql_in_use_connections = %v with three connections held, want 3", v)
	}
	if v := scraped("go_sql_max_open_connections"); v != float64(config.Database.MaxOpenConns) {
		t.Errorf("go_sql_max_open_connections = %v, want the configured %d", v, config.Database.MaxOpenConns)
	}
	for _, c := range held {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if v := scraped("go_sql_in_use_connections"); v != 0 {
		t.Errorf("go_sql_in_use_connections = %v after their release, want 0", v)
	}
}
