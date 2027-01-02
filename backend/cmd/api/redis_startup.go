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
	"github.com/michielvha/stackweaver/backend/internal/api/tracing"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/backend/internal/services/profile"
	"github.com/michielvha/stackweaver/backend/internal/services/sessions"
	"github.com/michielvha/stackweaver/backend/internal/services/totp"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/services/vcs"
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
	signingKeys      crypto.SigningKeys
	options          []v2routes.Option
	// metrics counts the server's requests and the claims that reports end; nil while metrics are off.
	metrics *metrics.Metrics
	// tracing gives the requests their traces; nil without a collector.
	tracing *tracing.Tracing
}

// waitForRedis is the startup wait; tests replace it.
var waitForRedis = queue.WaitFor

// openStartupStorage checks storage before route registration. Tests can replace the opener.
var openStartupStorage = openStorage

// buildRouter waits for Redis on the API's signal context, then checks storage before registering
// routes. The shared Redis client can reconnect after a startup outage. Only /readyz gets the
// probe. The caller owns the returned Redis client, which may be nil.
func buildRouter(ctx context.Context, database *gorm.DB, probe health.Pinger, rs redisStartup, svc routeServices) (*gin.Engine, *v2routes.AnsibleRouteServices, *queue.RedisQueue, error) {
	client, failed, err := waitForRedis(ctx, rs.prepared, rs.window)
	if err != nil {
		logger.Warnf("Redis startup wait: not connected after %d failed attempt(s): %v", failed, err)
		if ctx.Err() == nil {
			if client, err = rs.prepared.NewClient(); err != nil {
				logger.Errorf("building the API Redis client: %v", err)
			}
		}
	} else {
		logger.Infof("Redis startup wait: connected after %d failed attempt(s)", failed)
	}
	if client != nil {
		svc.tracing.Redis(client.Client())
	}
	storageConfig := objectstore.ConfigFromEnv()
	if svc.metrics != nil {
		storageConfig.Observe = svc.metrics.StorageRequest
	}
	store, err := openStartupStorage(ctx, database, storageConfig, time.Minute)
	if err != nil {
		if client != nil {
			_ = client.Close()
		}
		return nil, nil, nil, err
	}
	if svc.authProxy != nil && client != nil {
		svc.authProxy.KeepSignInGroups(client.Client())
	}
	// The other Redis consumers' attempts run on ctx too, so a stop signal ends them at once.
	opts := append([]v2routes.Option{v2routes.WithStartupContext(ctx), v2routes.WithMetrics(svc.metrics)}, svc.options...)
	opts = append(opts, v2routes.WithStorage(store))
	// SetupRoutes takes no context: its handlers run on request contexts, and ctx reaches the
	// startup Redis attempts through WithStartupContext.
	router, ansibleServices := routes.SetupRoutes(database, probe, client, rs.prepared, //nolint:contextcheck // see above
		svc.auth, svc.totp, svc.profile, svc.sessions, svc.apiKey, svc.githubAppManager, svc.authProxy, svc.signingKeys, opts...)
	return router, ansibleServices, client, nil
}
