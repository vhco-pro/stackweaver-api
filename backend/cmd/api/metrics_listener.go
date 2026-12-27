// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"gorm.io/gorm"
)

// newMetrics returns the metrics the API collects, or nil while METRICS_ADDR is not set. They describe
// the pool of db, which serves requests, and read the work and the launchers over two connections of
// their own, which connector opens as it opens the pool's.
func newMetrics(config Config, db *gorm.DB, connector driver.Connector) (*metrics.Metrics, error) {
	if config.Server.MetricsAddr == "" {
		return nil, nil //nolint:nilnil // no metrics is an answer, not a failure
	}
	pool, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("getting the request pool for METRICS_ADDR: %w", err)
	}
	m := metrics.New()
	m.DescribePool(pool)
	m.CollectDatabase(metrics.OpenDatabase(connector, config.Database.ConnMaxLifetime))
	return m, nil
}

// closeMetrics ends the metrics' own connections, once their server has drained.
func closeMetrics(m *metrics.Metrics) {
	if m == nil {
		return
	}
	if err := m.Close(); err != nil {
		logger.Warnf("Closing the database connections of the metrics: %v", err)
	}
}

// newMetricsServer returns the server of METRICS_ADDR, which answers GET and HEAD /metrics and
// nothing else, or nil without metrics. It has no authentication: the network decides who reaches it.
func newMetricsServer(config Config, m *metrics.Metrics) *http.Server {
	if m == nil {
		return nil
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	return &http.Server{
		Addr: config.Server.MetricsAddr,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The mux would redirect a path that only leads to /metrics once it is cleaned.
			if r.URL.EscapedPath() != "/metrics" {
				http.NotFound(w, r)
				return
			}
			mux.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       time.Minute,
	}
}

// apiServers are the API's server and, when metrics are on, the one that serves them, each with the
// address it is bound to.
type apiServers struct {
	api      *http.Server
	listener net.Listener

	metrics         *http.Server
	metricsListener net.Listener
}

// bindServers takes the address of api and of metricsServer, which may be nil, before either serves, so
// an address that is taken stops the start.
func bindServers(ctx context.Context, api, metricsServer *http.Server) (*apiServers, error) {
	var lc net.ListenConfig
	s := &apiServers{api: api, metrics: metricsServer}
	var err error
	if s.listener, err = lc.Listen(ctx, "tcp", api.Addr); err != nil {
		return nil, fmt.Errorf("binding the API's address: %w", err)
	}
	if metricsServer == nil {
		return s, nil
	}
	if s.metricsListener, err = lc.Listen(ctx, "tcp", metricsServer.Addr); err != nil {
		_ = s.listener.Close()
		return nil, fmt.Errorf("binding the metrics address METRICS_ADDR: %w", err)
	}
	return s, nil
}

// serve starts both servers. failed gets the error of one that stops before the shutdown.
func (s *apiServers) serve(failed func(error)) {
	start := func(name string, srv *http.Server, l net.Listener) {
		logger.Infof("%s starting on %s", name, l.Addr())
		go func() {
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed(fmt.Errorf("serving on %s: %w", l.Addr(), err))
			}
		}()
	}
	start("Server", s.api, s.listener)
	if s.metrics != nil {
		start("Metrics server", s.metrics, s.metricsListener)
	}
}

// shutdown drains both servers at the same time, within budget. The error is about the API's
// requests alone: a scrape that takes longer is cut off, and the next one asks for the same numbers.
func (s *apiServers) shutdown(budget time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	var wg sync.WaitGroup
	if s.metrics != nil {
		wg.Go(func() {
			if err := s.metrics.Shutdown(ctx); err != nil {
				logger.Warnf("Ending the scrapes that were still running: %v", err)
				_ = s.metrics.Close()
			}
		})
	}
	err := s.api.Shutdown(ctx)
	wg.Wait()
	return err
}
