// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/health"
	"github.com/michielvha/stackweaver/backend/internal/api/metrics"
	"github.com/michielvha/stackweaver/backend/internal/api/routes"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/profile"
	"github.com/michielvha/stackweaver/backend/internal/services/sessions"
	"github.com/michielvha/stackweaver/backend/internal/services/totp"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/storage"
	"gorm.io/gorm"
)

// redisStartup is the API's Redis configuration, read, validated and prepared before the database
// opens, so a misconfigured Redis stops the API before it contacts anything.
type redisStartup struct {
	prepared queue.Prepared
	// window is how long the startup wait retries Redis before the routes are registered.
	window time.Duration
}

// loadRedisStartup reads the Redis variables and REDIS_STARTUP_WAIT and prepares the TLS material.
// Each error names the variable and never its value.
func loadRedisStartup() (redisStartup, error) {
	cfg, err := queue.LoadConfigFromEnv()
	if err != nil {
		return redisStartup{}, err
	}
	window, err := parseStartupWait(os.Getenv("REDIS_STARTUP_WAIT"))
	if err != nil {
		return redisStartup{}, err
	}
	prepared, err := queue.Prepare(cfg)
	if err != nil {
		return redisStartup{}, err
	}
	return redisStartup{prepared: prepared, window: window}, nil
}

var errStartupWait = errors.New("REDIS_STARTUP_WAIT: not a duration")

// parseStartupWait reads REDIS_STARTUP_WAIT, a non-negative Go duration. Unset means zero: one
// attempt, as the API made before the wait existed.
func parseStartupWait(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, errStartupWait
	}
	return d, nil
}

// routeServices are the services the router takes besides its database and Redis.
type routeServices struct {
	auth             *auth.Service
	totp             *totp.Service
	profile          *profile.Service
	sessions         *sessions.Service
	apiKey           *apikey.Service
	githubAppManager *vcs.GitHubAppManager
	authProxy        *handlers.AuthProxy
	options          []v2routes.Option
	// metrics counts the server's requests and the claims that reports end; nil while metrics are off.
	metrics *metrics.Metrics
}

// waitForRedis is the startup wait; tests replace it.
var waitForRedis = queue.WaitFor

// buildRouter is the API's production path from a database handle to its router. It waits for
// Redis on ctx, main's signal context, with the prepared configuration, logs one summary of the wait, and hands the verified
// client to the routes for the terraform login exchange, so a Redis that answered within the
// window always leaves that route registered. An unreachable or unverifiable Redis is only logged:
// the routes then register no exchange route, and the other Redis consumers degrade as they always
// have. Object storage that does not answer is retried on ctx for as long as it takes, and /readyz
// reports it until then (reconnectingStorage). probe is what /readyz pings, and only the routes'
// readiness handler gets it. The returned client, which may be nil, belongs to the caller.
func buildRouter(ctx context.Context, database *gorm.DB, probe health.Pinger, rs redisStartup, svc routeServices) (*gin.Engine, *v2routes.AnsibleRouteServices, *queue.RedisQueue) {
	client, failed, err := waitForRedis(ctx, rs.prepared, rs.window)
	if err != nil {
		logger.Warnf("Redis startup wait: not connected after %d failed attempt(s), terraform login is disabled until the API restarts: %v", failed, err)
	} else {
		logger.Infof("Redis startup wait: connected after %d failed attempt(s)", failed)
	}
	// The other Redis consumers' attempts run on ctx too, so a stop signal ends them at once.
	opts := append([]v2routes.Option{v2routes.WithStartupContext(ctx), v2routes.WithMetrics(svc.metrics)}, svc.options...)
	opts = append(opts, v2routes.WithStorage(connectStorage(ctx, storage.ConfigFromEnv())))
	// SetupRoutes takes no context: its handlers run on request contexts, and ctx reaches the
	// startup Redis attempts through WithStartupContext.
	router, ansibleServices := routes.SetupRoutes(database, probe, client, rs.prepared, //nolint:contextcheck // see above
		svc.auth, svc.totp, svc.profile, svc.sessions, svc.apiKey, svc.githubAppManager, svc.authProxy, opts...)
	return router, ansibleServices, client
}
