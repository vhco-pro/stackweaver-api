// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/api/health"
	"github.com/michielvha/stackweaver/backend/internal/api/middleware"
	"github.com/michielvha/stackweaver/backend/internal/api/routes"
	"github.com/michielvha/stackweaver/backend/internal/api/tracing"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/handlers"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	svcaudit "github.com/michielvha/stackweaver/backend/internal/services/audit"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/backend/internal/services/profile"
	"github.com/michielvha/stackweaver/backend/internal/services/recoverytrust"
	"github.com/michielvha/stackweaver/backend/internal/services/runner"
	"github.com/michielvha/stackweaver/backend/internal/services/schema"
	"github.com/michielvha/stackweaver/backend/internal/services/sessions"
	teamsync "github.com/michielvha/stackweaver/backend/internal/services/team_sync"
	"github.com/michielvha/stackweaver/backend/internal/services/terraform"
	"github.com/michielvha/stackweaver/backend/internal/services/totp"
	"github.com/michielvha/stackweaver/backend/internal/services/usage"
	"github.com/michielvha/stackweaver/backend/internal/services/vcspoll"
	"github.com/michielvha/stackweaver/core/envfile"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/preparation"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/services/vcs/gitremote"
	"github.com/michielvha/stackweaver/core/settings"
	"github.com/michielvha/stackweaver/core/tofu"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

type Config struct {
	Server struct {
		Host         string        `yaml:"host"`
		Port         int           `yaml:"port"`
		ReadTimeout  time.Duration `yaml:"read_timeout"`
		WriteTimeout time.Duration `yaml:"write_timeout"`
		// MetricsAddr is where the API serves its metrics, from METRICS_ADDR alone. Empty is off.
		MetricsAddr string `yaml:"-"`
	} `yaml:"server"`
	Database repository.Config `yaml:"database"`
	Zitadel  struct {
		Issuer       string `yaml:"issuer"`
		ClientID     string `yaml:"client_id"`
		ClientSecret string `yaml:"client_secret"` //nolint:gosec // G117: config field, not a hardcoded secret
	} `yaml:"zitadel"`
}

func configureStorageQuota(getenv func(string) string) error {
	quota, err := settings.DeploymentStorageQuota(getenv)
	if err != nil {
		return err
	}
	repository.SetDeploymentStorageQuota(quota)
	return nil
}

// checkServerSettings refuses the settings the server does not start with. The migration command checks
// them too: once it has migrated the database, the previous release refuses to start as well.
func checkServerSettings() error {
	if _, err := vcspoll.SettingsFrom(os.LookupEnv); err != nil {
		return fmt.Errorf("configuring VCS polling: %w", err)
	}
	if err := configureStorageQuota(os.Getenv); err != nil {
		return fmt.Errorf("configuring the storage quota: %w", err)
	}
	if _, err := gitremote.PrivateHostsFromEnv(); err != nil {
		return fmt.Errorf("configuring Generic Git: %w", err)
	}
	if _, err := teamsync.ConfigFromEnv(); err != nil {
		return fmt.Errorf("configuring SSO team sync: %w", err)
	}
	if _, err := middleware.ClientAddressPolicyFromEnv(); err != nil {
		return fmt.Errorf("checking the client address settings: %w", err)
	}
	if _, err := settings.DeploymentProviderLockMode(os.Getenv); err != nil {
		return fmt.Errorf("checking the provider lock settings: %w", err)
	}
	// The largest time limit anyone may set also bounds how long a job token lives (#1618, D4).
	if _, err := settings.RunTimeoutMax(os.Getenv); err != nil {
		return fmt.Errorf("checking the time limit settings: %w", err)
	}
	if _, _, err := identityCheckSettings(os.Getenv); err != nil {
		return fmt.Errorf("checking the identity check settings: %w", err)
	}
	if _, err := hostedIdentityFromEnv(os.Getenv); err != nil {
		return err
	}
	// A replaced toolchain image names its digest, which the API cannot find out itself.
	if _, err := settings.PreparationTable(os.Getenv, preparation.DefaultTable()); err != nil {
		return fmt.Errorf("checking the preparation image settings: %w", err)
	}
	return nil
}

func main() {
	// `stackweaver-api healthcheck` probes a running API's /readyz for Docker Compose. It runs
	// before the generated env file and the logger, which hold nothing it needs, so an unrelated
	// credential problem never marks a serving API unhealthy.
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck(os.Stderr))
	}
	// `stackweaver-api migrate` migrates the database and exits, for the chart's pre-upgrade Job (#1119).
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(runMigrate(os.Args[2:], os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "keys" {
		os.Exit(runKeys(os.Args[2:], os.Stdout, os.Stderr))
	}

	if len(os.Args) > 1 && os.Args[1] == "storage" {
		logger.InitWithOptions(logger.Options{Output: os.Stderr})
		os.Exit(runStorage(os.Args[2:], os.Stdout, os.Stderr))
	}

	// Before anything reads the environment: load the env file a Docker Compose install names,
	// so values zitadel-init generated after this container was created are in place. The
	// logger is not initialised yet, so a failure goes to stderr.
	if err := envfile.LoadGeneratedFromEnvironment(); err != nil {
		fmt.Fprintln(os.Stderr, "startup:", err)
		os.Exit(1)
	}

	// Initialize logger first (reads LOG_LEVEL from environment)
	logLevel := os.Getenv("LOG_LEVEL")
	logger.Init(logLevel)
	pollSettings, err := vcspoll.SettingsFrom(os.LookupEnv)
	if err != nil {
		logger.Fatalf("Configuring VCS polling: %v", err)
	}
	logger.Infof("STACKWEAVER_VCS_POLLING enabled=%t", pollSettings.Enabled)
	// Validate these settings before opening any connections.
	if err := checkServerSettings(); err != nil {
		logger.Fatalf("startup: %v", err)
	}
	teamSyncConfig, err := teamsync.ConfigFromEnv()
	if err != nil {
		logger.Fatalf("Configuring SSO team sync: %v", err)
	}

	// One signal context for the whole process (#1119): it bounds the migration, is checked before
	// serving, and ends the server. A signal before serving exits 1 at the next of those points.
	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	if err := checkDeploymentGalaxyServers(); err != nil {
		logger.Fatalf("Checking deployment Galaxy servers: %v", err)
	}
	if err := settings.CheckJobCAFile(os.Getenv, os.ReadFile); err != nil {
		logger.Errorf("Jobs run without the extra CA certificates: %v", err)
	}

	config, fromFile, err := loadConfigFile()
	if err != nil {
		logger.Fatalf("Loading configuration: %v", err)
	}
	if !fromFile {
		logger.Info("No config file found, using environment variables only")
	}

	// Refuse a pool too small for the scheduler's tick lock before opening it (#1212).
	if err := checkDatabasePool(config.Database); err != nil {
		logger.Fatalf("Checking the database pool: %v", err)
	}
	// The audit schema is process-wide and fixed by its first read, so it is set before any query.
	if err := configureAuditSchema(config.Database); err != nil {
		logger.Fatalf("startup: %v", err)
	}
	migrationLogin, err := migrationLoginFromEnv(os.Getenv)
	if err != nil {
		logger.Fatalf("Reading the migration login: %v", err)
	}

	// Redis settings are checked before anything is contacted: a malformed or refused setting, or an
	// unusable certificate file, stops the API here, naming the variable.
	redisStartup, err := loadRedisStartup()
	if err != nil {
		logger.Fatalf("Reading the Redis configuration: %v", err)
	}

	apiTracing, err := tracing.FromEnv(ctx, os.Getenv)
	if err != nil {
		logger.Fatalf("Setting up tracing: %v", err)
	}
	if apiTracing != nil {
		logger.Info("Exporting traces over OTLP")
	}

	// A bad identity check interval stops the API before anything is contacted (#1128, D3).
	identityInterval, identityMaxStaleness, err := identityCheckSettings(os.Getenv)
	if err != nil {
		logger.Fatalf("Invalid identity check settings: %v", err)
	}

	// Initialize GitHub App Manager (loaded once at startup - like Terraform Enterprise). A
	// configured key file that cannot be used stops the API here, before anything is contacted.
	githubAppManager, err := vcs.NewGitHubAppManager()
	switch {
	case errors.Is(err, vcs.ErrGitHubAppKeyFile):
		logger.Fatalf("Refusing to start: %v", err)
	case err != nil:
		logger.Warnf("Failed to initialize GitHub App Manager: %v (GitHub App features will be disabled)", err)
		githubAppManager = nil
	case githubAppManager != nil && githubAppManager.IsEnabled():
		logger.Info("GitHub App Manager initialized successfully")
	default:
		logger.Info("GitHub App Manager not configured (set GITHUB_APP_ID, GITHUB_APP_NAME, and GITHUB_APP_PRIVATE_KEY to enable)")
	}

	// Initialize database. The pool and the readiness probe open their connections with one connector,
	// so a certificate file replaced meanwhile cannot leave one of them working without the other.
	connector, err := repository.Connector(config.Database)
	if err != nil {
		logger.Fatalf("Failed to prepare the database connection: %v", err)
	}
	db, err := repository.OpenDatabase(config.Database, connector)
	if err != nil {
		logger.Fatalf("Failed to connect to database: %v", err)
	}
	// Before anything else uses db: the statements of requests get their spans from its callbacks.
	if err := apiTracing.Database(db); err != nil {
		logger.Fatalf("Setting up tracing: %v", err)
	}
	// Refuse an older PostgreSQL server before anything touches the schema.
	if err := checkPostgresVersion(func() (string, error) {
		var v string
		err := db.WithContext(ctx).Raw("SHOW server_version_num").Scan(&v).Error
		return v, err
	}); err != nil {
		logger.Fatalf("startup: %v", err)
	}
	keyring := encryptionkey.Process()
	// Run and Ansible configuration data is sealed at rest under the keyring, which the migration's
	// key check turns to the recorded active key before any step writes.
	models.SetPlanOutputSealer(keyring)

	// Migrate the database under the global migration lock (#1119). A failure, a database a newer
	// release migrated, or a stop signal ends the start here, before anything serves.
	logger.Info("Running database migrations...")
	if err := migrateDatabase(ctx, db, config.Database, migrationLogin, schema.Options{StateCrypto: keyring, NotificationCrypto: keyring, OpenObjectStore: openExistingObjectStore}); err != nil {
		logger.Fatalf("Migrating the database: %v", err)
	}
	keyLease := repository.NewEncryptionKeyLease(db, keyring, "api")
	if err := keyLease.Renew(ctx); err != nil {
		logger.Fatalf("Starting the encryption key heartbeat: %v", err)
	}
	go keyLease.Run(ctx, logger.Warnf)
	signingKeys := repository.EncryptionSigningKeys(db, keyring)
	storedDecoySecret, err := watchDecoySecret(ctx, db, keyring)
	if err != nil {
		logger.Fatalf("Setting up the login pages: %v", err)
	}

	if onMigrated != nil {
		onMigrated(db)
	}
	if err := probeAuditAccess(ctx, db); err != nil {
		logger.Fatalf("startup: %v", err)
	}

	// Only now: the migration's own login, when there is one, has no session left.
	planOutputsSealed := startPlanOutputSealing(ctx, db)

	// Older notification rows remain readable while their destinations are sealed.
	go func() {
		if err := repository.NewNotificationConfigurationRepository(db).SealURLs(ctx, keyring); err != nil && ctx.Err() == nil {
			logger.Warnf("Sealing stored notification destinations: %v", err)
		}
	}()

	// The hosted binding (#1113, D3): read once, before the router serves, and read-only from then
	// on. An invalid configuration stops the API with the reason.
	hostedIdentity, err := hostedIdentityFromEnv(os.Getenv)
	if err != nil {
		logger.Fatalf("Invalid hosted identity binding: %v", err)
	}
	repository.SetHostedBinding(hostedIdentity)
	if hostedIdentity != nil {
		logger.Infof("Hosted capacity offers the identity binding %q (%s, ServiceAccount %s)", hostedIdentity.Name, hostedIdentity.Mechanism, hostedIdentity.ServiceAccount)
	}

	// Seed official Terraform versions (like TFE's built-in version catalog)
	// Surface a mistyped TOFU_RELEASES_URL / TOFU_VERSION_INDEX_URL at boot rather than on the
	// first run of the day. Non-fatal: an unusable override falls back to upstream.
	if err := tofu.ValidateSources(); err != nil {
		logger.Warnf("%v", err)
	}
	// The installation default OpenTofu version (#1069, D2): a value that is neither empty, latest
	// nor an exact version is treated as unset, and said so here.
	if err := settings.CheckInstallationTofuVersion(os.Getenv); err != nil {
		logger.Warnf("%v", err)
	}
	if ctx.Err() != nil {
		logger.Fatalf("Stopped before serving: %v", context.Cause(ctx))
	}
	handlers.SeedOfficialVersions(db, os.Getenv)
	logger.Info("Terraform versions seeded")

	// Initialize repositories
	userRepo := repository.NewUserRepository(db)
	browserSessionRepo := repository.NewBrowserSessionRepository(db)
	// One Sessions for the whole process: sign-in starts sessions through it and every
	// cookie-authenticated request resolves through it.
	sessionLimits, err := sessionLimitsFromEnv(os.Getenv)
	if err != nil {
		logger.Fatalf("Invalid browser session settings: %v", err)
	}
	logger.Infof("Browser sessions: signed out after %s idle and %s in total, checked against Zitadel every %s",
		sessionLimits.Idle, sessionLimits.Absolute, sessionLimits.Liveness)
	browserSessions := auth.NewSessions(browserSessionRepo, sessionLimits, time.Now)

	// Initialize auth service
	authService := auth.NewService(userRepo)
	// Launcher credential checks may hold a quarter of the pool at once, so requests with unknown
	// credentials on the runner routes cannot take the connections other requests need.
	authService.LimitRunnerLookups(auth.RunnerLookupCap(config.Database.MaxOpenConns))

	// Initialize Zitadel verifier
	// Prefer environment variables over config file values
	zitadelClientID := os.Getenv("ZITADEL_API_CLIENT_ID")
	if zitadelClientID == "" {
		zitadelClientID = config.Zitadel.ClientID
	}

	zitadelClientSecret := os.Getenv("ZITADEL_API_CLIENT_SECRET")
	if zitadelClientSecret == "" {
		zitadelClientSecret = config.Zitadel.ClientSecret
	}

	zitadelIssuer := os.Getenv("ZITADEL_ISSUER")
	if zitadelIssuer == "" {
		zitadelIssuer = config.Zitadel.Issuer
	}

	// ZITADEL_INTERNAL_ADDR is used for JWKS fetching and gRPC connections (stays on localhost)
	// ZITADEL_ISSUER may be an external domain (e.g. https://zitadel.example.com) for JWT validation
	zitadelInternalAddr := os.Getenv("ZITADEL_INTERNAL_ADDR")
	if zitadelInternalAddr == "" {
		zitadelInternalAddr = "internal-zitadel:8080"
	}

	if err := authService.InitializeZitadel(zitadelIssuer, zitadelClientID, zitadelClientSecret, zitadelInternalAddr); err != nil {
		logger.Fatalf("Failed to initialize Zitadel verifier: %v", err)
	}
	// AUD-012: register the Stackweaver client_ids an access token may carry in `aud`. The only
	// access token the API verifies is the one received at browser sign-in, issued to the BFF
	// client, verified once and none of its claims read; the API client id covers any future
	// service-to-service token. Tokens for other clients on the same Zitadel instance are rejected.
	authService.RegisterAudience(zitadelClientID)
	authService.RegisterAudience(os.Getenv("ZITADEL_BFF_CLIENT_ID"))

	loginServicePAT := os.Getenv("ZITADEL_LOGIN_SERVICE_USER_TOKEN")
	if loginServicePAT == "" {
		logger.Warn("ZITADEL_LOGIN_SERVICE_USER_TOKEN not set, TOTP service will not be available")
	}

	var totpService *totp.Service
	if loginServicePAT != "" {
		totpService, err = totp.NewService(zitadelIssuer, zitadelInternalAddr, loginServicePAT)
		if err != nil {
			logger.Warnf("Failed to initialize TOTP service: %v", err)
		}
	}

	// Initialize Profile service
	var profileService *profile.Service
	if loginServicePAT != "" {
		profileService, err = profile.NewService(zitadelIssuer, zitadelInternalAddr, loginServicePAT)
		if err != nil {
			logger.Warnf("Failed to initialize Profile service: %v", err)
		}
	}

	// Initialize Sessions service
	var sessionsService *sessions.Service
	if loginServicePAT != "" {
		sessionsService, err = sessions.NewService(zitadelIssuer, zitadelInternalAddr, loginServicePAT)
		if err != nil {
			logger.Warnf("Failed to initialize Sessions service: %v", err)
		}
	}

	// Initialize API Key service
	apiKeyRepo := repository.NewAPIKeyRepository(db)
	orgRepo := repository.NewOrganizationRepository(db)
	projectRepo := repository.NewProjectRepository(db)
	teamRepo := repository.NewTeamRepository(db)
	apiKeyService := apikey.NewService(apiKeyRepo, orgRepo, projectRepo, teamRepo)
	// The deployment's hosted registration secret, stored as a hash only and replaced when it
	// changes, so a rotated-out value is refused from this start on (#933, D9, AC69). Without it no
	// hosted launcher can register and hosted pools wait for capacity.
	if secret := strings.TrimSpace(os.Getenv("STACKWEAVER_HOSTED_SECRET")); secret != "" {
		if _, err := apiKeyService.UpsertHostedSecret(apikey.HostedSecretName, secret); err != nil {
			logger.Fatalf("Storing the hosted registration secret: %v", err)
		}
	} else {
		logger.Warnf("STACKWEAVER_HOSTED_SECRET is not set: no hosted launcher can register, so runs and jobs on hosted pools stay pending")
	}

	// Set API key service in auth service for authentication
	authService.SetAPIKeyService(apiKeyService)
	// Personal tokens follow the identity sweep's verdicts; stored states are enforced even when no
	// sweep runs (#1128, D3, D4). Without a sweep nothing asks Zitadel, so its silence has no limit.
	enforcedStaleness := identityMaxStaleness
	if loginServicePAT == "" {
		enforcedStaleness = 0
	}
	authService.SetIdentityStore(repository.NewUserIdentityRepository(db), enforcedStaleness)
	authService.SetBrowserSessions(browserSessions)

	// The platform administrator (#132): the deployment's declared list is applied at every
	// sign-in, and a removal takes effect here, at the restart that loads the new list.
	platformAdminConfig, err := platformAdminConfigFromEnv()
	if err != nil {
		logger.Fatalf("Invalid platform administration settings: %v", err)
	}
	platformAdmin := platformadmin.NewService(userRepo, authService, svcaudit.New(db), platformAdminConfig)
	if err := platformAdmin.Reconcile(context.Background()); err != nil {
		logger.Errorf("Failed to reconcile the declared platform administrators: %v", err)
	}
	authService.SetPlatformAdminSeeder(platformAdmin)

	// ANSIBLE_SCHEDULER_ENABLED=false stops schedules firing on their cron. The scheduler itself is
	// the one the routes build, started below in both modes: held jobs, workflows, schedule outcomes
	// and notifications advance whatever the flag says (#924).
	schedulerEnabled := os.Getenv("ANSIBLE_SCHEDULER_ENABLED") != "false" // Enabled by default

	// Initialize Auth Proxy for custom login UI (replaces the hosted Zitadel login-ui container)
	// Round 25 hardening (item 15): in production, refuse to start when
	// ZITADEL_API_CLIENT_ID is empty. Without it, backchannel-logout
	// audience binding silently disables and any Zitadel-signed
	// logout_token from any other RP on the same instance can terminate
	// sessions in this app (Round 23 Finding 1). The handler-side check
	// in `getBackchannelVerifier` would also panic, but only on first
	// backchannel request - possibly hours/days after deploy. Failing
	// here at startup gives the operator instant feedback (pod
	// CrashLoopBackOff visible in helm install output).
	isProduction := os.Getenv("GIN_MODE") == "release"
	if isProduction && loginServicePAT != "" && zitadelClientID == "" {
		logger.Errorf("startup: ZITADEL_API_CLIENT_ID is empty in production - refusing to start. Set ZITADEL_API_CLIENT_ID to the OIDC client_id this RP is registered under at Zitadel (required for backchannel-logout audience binding per OIDC §2.6).")
		os.Exit(1)
	}

	// Browser sign-in needs the BFF client and the login service token; release mode refuses to
	// start without them, and any mode warns about a plain-http app URL the Secure session cookie
	// cannot work on.
	browserAuthWarnings, err := checkBrowserAuthConfig(os.Getenv, isProduction)
	if err != nil {
		logger.Errorf("startup: refusing to start: %v", err)
		os.Exit(1)
	}
	for _, w := range browserAuthWarnings {
		logger.Warn("startup: " + w)
	}

	// #829: parse the notification mode whether or not the auth proxy is enabled, so a typo or a
	// production return_code fails at startup instead of silently changing how codes are sent.
	notificationMode, err := handlers.ParseNotificationMode(
		os.Getenv("STACKWEAVER_NOTIFICATION_MODE"),
		handlers.AllowReturnCode(os.Getenv(handlers.AllowReturnCodeVar)),
		isProduction,
	)
	if err != nil {
		logger.Errorf("startup: %v", err)
		os.Exit(1)
	}

	var authProxy *handlers.AuthProxy
	var identitySweep *auth.IdentitySweep
	if loginServicePAT != "" {
		zitadelInternalURL := "http://" + zitadelInternalAddr
		// F-sec-5/6 lockout - env-overridable so prod / staging / dev
		// can each pick a sensible threshold. The defaults inside
		// NewAuthProxy (5 attempts in 15 min) cover the common case;
		// here we only override when the operator explicitly opts in.
		lockoutThreshold := 0
		if v := os.Getenv("STACKWEAVER_LOGINNAME_LOCKOUT_THRESHOLD"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				lockoutThreshold = n
			}
		}
		var lockoutWindow time.Duration
		if v := os.Getenv("STACKWEAVER_LOGINNAME_LOCKOUT_WINDOW"); v != "" {
			if d, err := time.ParseDuration(v); err == nil {
				lockoutWindow = d
			}
		}
		// Round 25 Wave 5 (item 5): parse STACKWEAVER_POST_LOGOUT_HOSTS
		// (comma-separated extra hosts the EndSession redirect-host
		// allowlist will accept on top of STACKWEAVER_APP_URL's host).
		var postLogoutHosts []string
		if v := os.Getenv("STACKWEAVER_POST_LOGOUT_HOSTS"); v != "" {
			for _, h := range strings.Split(v, ",") {
				if h = strings.TrimSpace(h); h != "" {
					postLogoutHosts = append(postLogoutHosts, h)
				}
			}
		}

		// AUD-113/AUD-071: parse STACKWEAVER_TRUSTED_HOSTS (comma-separated extra
		// hosts honored in X-Forwarded-Host / X-Zitadel-* headers when building the
		// OIDC discovery doc + IdP redirect URLs). The hosts of STACKWEAVER_PUBLIC_URL,
		// STACKWEAVER_APP_URL and the Zitadel issuer are added automatically in
		// NewAuthProxy; this is for any additional fronting hostname.
		var trustedForwardHosts []string
		if v := os.Getenv("STACKWEAVER_TRUSTED_HOSTS"); v != "" {
			for _, h := range strings.Split(v, ",") {
				if h = strings.TrimSpace(h); h != "" {
					trustedForwardHosts = append(trustedForwardHosts, h)
				}
			}
		}

		// Round 25 Wave 6 (item 6 / Round 22 OOS): parse the optional
		// shared decoy secret. Base64-encoded ≥32 bytes. Empty / unset →
		// the decoy ids follow the installation's stored secret, which
		// every replica shares. Misconfiguration
		// (set but invalid encoding / too short) is fatal in production
		// so the operator notices.
		var decoySecret []byte
		if raw := os.Getenv("STACKWEAVER_DECOY_SECRET"); raw != "" {
			decoded, err := base64.StdEncoding.DecodeString(raw)
			switch {
			case err != nil:
				if isProduction {
					logger.Errorf("startup: STACKWEAVER_DECOY_SECRET is not valid base64 (production refuses to start with a bad shared secret): %v", err)
					os.Exit(1)
				}
				logger.Warnf("startup: STACKWEAVER_DECOY_SECRET is not valid base64 - falling back to the stored secret: %v", err)
			case len(decoded) < 32:
				if isProduction {
					logger.Errorf("startup: STACKWEAVER_DECOY_SECRET decodes to only %d bytes (need ≥32) - production refuses to start", len(decoded))
					os.Exit(1)
				}
				logger.Warnf("startup: STACKWEAVER_DECOY_SECRET decodes to only %d bytes (need ≥32) - falling back to the stored secret", len(decoded))
			default:
				decoySecret = decoded
				logger.Info("auth proxy: STACKWEAVER_DECOY_SECRET configured - decoy ids will be stable across replicas")
			}
		}

		authProxy = handlers.NewAuthProxy(handlers.AuthProxyConfig{
			ZitadelInternalURL:        zitadelInternalURL,
			ZitadelIssuer:             zitadelIssuer,
			PAT:                       loginServicePAT,
			EncryptionKey:             encryptionkey.Resolve(os.Getenv("ENCRYPTION_KEY")),
			SigningKeys:               signingKeys,
			BFFClientID:               os.Getenv("ZITADEL_BFF_CLIENT_ID"),
			BFFClientSecret:           os.Getenv("ZITADEL_BFF_CLIENT_SECRET"),
			LoginTransactions:         browserSessionRepo,
			MethodChanges:             auth.NewMethodChangeLock(db),
			SignIn:                    authService,
			BrowserSessions:           browserSessions,
			ClientID:                  zitadelClientID,
			NotificationMode:          notificationMode,
			DefaultRedirectURI:        os.Getenv("STACKWEAVER_DEFAULT_REDIRECT_URI"),
			AutoSubmitCode:            os.Getenv("STACKWEAVER_AUTO_SUBMIT_CODE") == "true",
			CustomRequestHeaders:      os.Getenv("CUSTOM_REQUEST_HEADERS"),
			IsProduction:              isProduction,
			PublicFrontendURL:         os.Getenv("STACKWEAVER_APP_URL"),
			PublicAPIBaseURL:          os.Getenv("STACKWEAVER_PUBLIC_URL"),
			TrustedForwardHosts:       trustedForwardHosts,
			PostLogoutAllowedHosts:    postLogoutHosts,
			DecoySecret:               decoySecret,
			StoredDecoySecret:         storedDecoySecret,
			LoginNameLockoutThreshold: lockoutThreshold,
			LoginNameLockoutWindow:    lockoutWindow,
			ServerWriteTimeout:        config.Server.WriteTimeout,
		})
		logger.Info("Auth Proxy initialized for custom login UI")
		// Each sign-in through an identity provider applies that provider's groups answer to the
		// user's SSO memberships. The proxy also answers which login providers a user is offered.
		authProxy.EnableTeamSync(teamsync.NewService(teamSyncConfig, db, svcaudit.New(db), authProxy), userRepo, teamsync.AlwaysAssertedIDPsFromEnv())
		if teamSyncConfig.Enabled {
			logger.Info("SSO team sync enabled")
			if teamSyncConfig.FollowSoleProvider {
				logger.Warn("OIDC_TEAMS_FOLLOW_SOLE_PROVIDER is on: a team without an SSO provider ID follows the sole login provider of the signing-in user's Zitadel organization. Use it only on an installation with one tenant")
			}
		}
		// Browser sessions are checked against Zitadel through the proxy's connection, with the
		// login service account, once per liveness interval.
		browserSessions.SetLiveness(auth.NewZitadelLiveness(browserSessionRepo, authProxy, browserSessions.Limits().Liveness))
		// Sign-out and expiry end the Zitadel session too, through the same connection.
		browserSessions.SetZitadel(authProxy)
		// Personal tokens follow the owner's Zitadel state through the proxy connection.
		_, identityLine := identityStartup(true, identityInterval, identityMaxStaleness)
		logger.Info(identityLine)
		identitySweep = auth.NewIdentitySweep(repository.NewUserIdentityRepository(db), authProxy, svcaudit.New(db), identityInterval, identityMaxStaleness)
	} else {
		logger.Warn("Auth Proxy not initialized - ZITADEL_LOGIN_SERVICE_USER_TOKEN not set")
		_, identityLine := identityStartup(false, identityInterval, identityMaxStaleness)
		logger.Warn(identityLine)
		if teamSyncConfig.Enabled {
			logger.Warn("SSO team sync is enabled but cannot run: it is applied by the auth proxy")
		}
	}

	publicationCapacity, err := statePublicationCapacity(os.Getenv("STACKWEAVER_STATE_PUBLICATION_QUALIFICATION"), config.Server.ReadTimeout, config.Server.WriteTimeout)
	if err != nil {
		logger.Fatalf("Invalid state publication capacity: %v", err)
	}

	authorities, err := recoverytrust.Load(os.Getenv("STACKWEAVER_RUNTIME_AUTHORITY_FILE"))
	if err != nil {
		logger.Fatalf("Invalid runner recovery authorities: %v", err)
	}
	var routeWorkers []func()
	routeOptions := []v2routes.Option{
		v2routes.WithWorkerStart(func(start func()) { routeWorkers = append(routeWorkers, start) }),
		v2routes.WithEncryptionKeyring(keyring),
		v2routes.WithRegistryPublishLimiter(handlers.NewRegistryPublishLimiter()),
		v2routes.WithVCSPollingEnabled(pollSettings.Enabled),
		v2routes.WithPlatformAdmin(platformAdmin), v2routes.WithStateDisposal(ctx), v2routes.WithStatePublicationCapacity(publicationCapacity),
		v2routes.WithAuditProtection(migrationLogin.protection()),
		v2routes.WithStorageMaintenanceDatabase(func() (*gorm.DB, error) {
			return repository.OpenDatabase(config.Database, connector)
		}),
	}
	if authorities != nil {
		routeOptions = append(routeOptions, v2routes.WithMutationAdmissionAuthority(authorities.Supervisors()),
			v2routes.WithRunnerIsolationAuthority(authorities.Independent()))
	}
	probe := repository.OpenProbe(config.Database, connector)
	apiMetrics, err := newMetrics(config, db, connector)
	if err != nil {
		logger.Fatalf("Setting up metrics: %v", err)
	}
	// Assemble the server after the Redis wait and storage check. The audit verify routes get
	// the configured pool size and write timeout.
	srv, ansibleServices, apiRedis, err := newAPIServer(ctx, config, db, probe, redisStartup, routeServices{
		auth:             authService,
		totp:             totpService,
		profile:          profileService,
		sessions:         sessionsService,
		apiKey:           apiKeyService,
		githubAppManager: githubAppManager,
		authProxy:        authProxy,
		signingKeys:      signingKeys,
		options:          routeOptions,
		metrics:          apiMetrics,
		tracing:          apiTracing,
	})
	if err != nil {
		if ctx.Err() != nil {
			logger.Fatalf("Stopped before serving: %v", context.Cause(ctx))
		}
		logger.Fatalf("Opening API storage: %v", err)
	}
	srv.Handler = health.WithEncryptionLease(srv.Handler, keyring.CheckLease)

	// One scheduler, the routes' own: run now and the tick share its services. Every replica runs
	// it; the tick lock lets one at a time do a tick's work.
	schedulerService := ansibleServices.Scheduler
	schedulerService.SetCronEnabled(schedulerEnabled)
	// Job retention opens one connection of its own for each pass, beside the pool (#1487).
	schedulerService.SetRetentionDatabase(func() (*gorm.DB, error) { return repository.NewDatabase(config.Database) })

	if ctx.Err() != nil {
		logger.Fatalf("Stopped before serving: %v", context.Cause(ctx))
	}

	servers, err := bindServers(ctx, srv, newMetricsServer(config, apiMetrics))
	if err != nil {
		logger.Fatalf("Server failed to start: %v", err)
	}
	// The identity sweep runs on every replica; only the holder of its lease sweeps.
	var stopIdentity func()
	if identitySweep != nil {
		identitySweep.Start(ctx)
		stopIdentity = identitySweep.Stop
	}

	servers.serve(func(err error) { logger.Fatalf("Server failed to start: %v", err) })

	// The workers start only here. Until the ports are bound a start can still be refused, and its workers
	// would have queued runs or deleted objects by then. The launcher monitor counts its grace from now, when launchers can reach
	// this API: counted from earlier, a long start would end the applies of launchers that are alive.
	for _, start := range routeWorkers {
		start()
	}

	// Initialize Drift Detection Service for Terraform workspaces
	var driftDetectionService *terraform.DriftDetectionService
	driftDetectionEnabled := os.Getenv("TERRAFORM_DRIFT_DETECTION_ENABLED") != "false" // Enabled by default

	if driftDetectionEnabled {
		workspaceRepo := repository.NewWorkspaceRepository(db)
		runRepo := repository.NewRunRepository(db)
		configVersionRepo := repository.NewConfigurationVersionRepository(db)

		driftDetectionService = terraform.NewDriftDetectionService(
			workspaceRepo,
			runRepo,
			configVersionRepo,
		)

		// Start the drift detection service
		driftDetectionService.Start()
		logger.Info("Terraform Drift Detection Service started")
	} else {
		logger.Info(`Drift Detection Service disabled (TERRAFORM_DRIFT_DETECTION_ENABLED="false"; unset it or set any other value to re-enable)`)
	}

	// Initialize and start Runner Monitor Service (marks stale runners as offline)
	runnerMonitorEnabled := os.Getenv("RUNNER_MONITOR_ENABLED") != "false" // Enabled by default
	var runnerMonitorService *runner.MonitorService
	if runnerMonitorEnabled {
		runnerRepo := repository.NewRunnerRepository(db)
		runnerMonitorService = runner.NewMonitorService(runnerRepo)
		runnerMonitorService.SetLostLauncherHandling(repository.NewRunRepository(db), apiKeyService)
		go runnerMonitorService.Start(context.Background())
		logger.Info("Runner Monitor Service started")
	} else {
		logger.Info(`Runner Monitor Service disabled (RUNNER_MONITOR_ENABLED="false"; unset it or set any other value to re-enable)`)
	}

	var usageReporter usage.Reporter
	if apiMetrics != nil {
		usageReporter = apiMetrics
	}
	usageDone := make(chan struct{})
	go func() {
		defer close(usageDone)
		usage.NewReconciler(db, logger.Get(), usageReporter).Run(ctx)
	}()
	schedulerService.Start()
	if schedulerEnabled {
		logger.Info("Ansible scheduler started")
	} else {
		logger.Info(`Ansible scheduler started without cron firing (ANSIBLE_SCHEDULER_ENABLED="false"; unset it or set any other value to fire schedules on their cron)`)
	}

	// The sweeper ends expired browser sessions (and their Zitadel sessions) every minute. It runs
	// on every replica; sweeping is idempotent. It stops when the server shuts down.
	sweepCtx, stopSweeper := context.WithCancel(context.Background())
	sweeperDone := make(chan struct{})
	go func() {
		defer close(sweeperDone)
		browserSessions.RunSweeper(sweepCtx, auth.SweepInterval)
	}()

	// Wait for interrupt signal
	<-ctx.Done()
	stopSignals()

	logger.Info("Shutting down server...")

	// The identity sweep stops concurrently with the other services and the HTTP drain, and the
	// process does not exit before its Stop returns, even when the drain fails (#1128, D3).
	drainErr := shutdownWithIdentity(stopIdentity, func() error {
		stopSweeper()
		<-sweeperDone
		<-usageDone

		schedulerService.Stop()
		logger.Info("Ansible scheduler stopped")

		// Stop drift detection service if running
		if driftDetectionService != nil {
			driftDetectionService.Stop()
			logger.Info("Terraform Drift Detection Service stopped")
		}

		// Stop runner monitor service if running
		if runnerMonitorService != nil {
			runnerMonitorService.Stop()
			logger.Info("Runner Monitor Service stopped")
		}

		// The servers and the canceled sealing worker share the shutdown deadline.
		deadline := time.Now().Add(5 * time.Second)
		shutdownCtx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		err := servers.shutdown(time.Until(deadline))
		if onPlanOutputSealingWait != nil {
			onPlanOutputSealingWait()
		}
		select {
		case <-planOutputsSealed:
		case <-shutdownCtx.Done():
			logger.Warn("Sealing the plan output of earlier runs did not stop in time")
		}
		// Last, so that a collector that is down takes none of the budget from the others. It does not fail the shutdown.
		if err := apiTracing.Shutdown(shutdownCtx); err != nil {
			logger.Warnf("Stopping tracing: %v", err)
		}
		return err
	})
	if drainErr != nil {
		logger.Fatalf("Server forced to shutdown: %v", drainErr)
	}

	closeMetrics(apiMetrics)
	// No /readyz is left to ping on the probe's connection.
	if err := probe.Close(); err != nil {
		logger.Warnf("Closing the database connection of /readyz: %v", err)
	}

	// Close the shared Redis client after the server drains.
	if apiRedis != nil {
		if err := apiRedis.Close(); err != nil {
			logger.Warnf("Closing the API Redis client: %v", err)
		}
	}

	logger.Info("Closing the API database pool")
	closePool(db)
	logger.Info("Server exited")
}

// loadConfig reads the configuration the server and the healthcheck command share. When CONFIG_PATH
// is set, that file must be read and parsed. When it is unset, config/config.yaml is tried, and a
// missing or unreadable file means defaults plus environment overrides (file-free Kubernetes
// deploys); any other read error, and malformed YAML, is an error.
func loadConfig() (Config, error) {
	config, _, err := loadConfigFile()
	return config, err
}

// loadConfigFile is loadConfig that also reports whether a config file was read.
func loadConfigFile() (Config, bool, error) {
	configPath := os.Getenv("CONFIG_PATH")
	explicitPath := configPath != ""
	if !explicitPath {
		configPath = "config/config.yaml"
	}

	config := defaultConfig()
	configData, err := os.ReadFile(configPath) //nolint:gosec // configPath is from environment variable, validated
	switch {
	case err == nil:
		if err := yaml.Unmarshal(configData, &config); err != nil {
			return Config{}, false, fmt.Errorf("parsing config file %s: %w", configPath, err)
		}
	case !explicitPath && (errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission)):
		// No usable default file: defaults and environment overrides only.
	default:
		return Config{}, false, fmt.Errorf("reading config file %s: %w", configPath, err)
	}

	// Apply environment variable overrides (allows Kubernetes deployments to
	// inject configuration without modifying config.yaml).
	applyEnvOverrides(&config)
	return config, err == nil, nil
}

// serverListenAddr is the address the server binds: IPv6 hosts bracketed, an empty host the IPv4
// wildcard.
// routeServices are the services the API's routes are built from.
// newAPIServer assembles the router and HTTP server through buildRouter, which waits for Redis
// and storage on ctx. The readiness check gets the caller's probe connection. The audit verify
// routes get the configured pool size and write timeout. The caller owns the returned Redis
// client, which may be nil.
func newAPIServer(ctx context.Context, config Config, db *gorm.DB, probe health.Pinger, rs redisStartup, s routeServices) (*http.Server, *v2routes.AnsibleRouteServices, *queue.RedisQueue, error) {
	s.options = append(append([]v2routes.Option{}, s.options...), v2routes.WithAuditVerifyLimits(config.Database.MaxOpenConns, config.Server.WriteTimeout))
	router, ansibleServices, client, err := buildRouter(ctx, db, probe, rs, s)
	if err != nil {
		return nil, nil, nil, err
	}
	// An inventory hand write's lock wait is a third of the write timeout, so its busy answer arrives
	// before the listener closes the response (#1165, D2).
	settings.SetServerWriteTimeout(config.Server.WriteTimeout)
	return &http.Server{
		Addr:         serverListenAddr(config),
		Handler:      routes.Measured(router, s.metrics, s.tracing),
		ReadTimeout:  config.Server.ReadTimeout,
		WriteTimeout: config.Server.WriteTimeout,
	}, ansibleServices, client, nil
}

func serverListenAddr(config Config) string {
	return health.ListenAddr(config.Server.Host, config.Server.Port)
}

// healthcheckURL is the /readyz URL the healthcheck command probes for a configuration: a wildcard
// host is reached on its family's loopback address, and port 0 is refused.
func healthcheckURL(config Config) (string, error) {
	addr, err := health.ResolveProbeAddr(config.Server.Host, config.Server.Port)
	if err != nil {
		return "", err
	}
	return health.ProbeURL(addr), nil
}

// minDatabaseOpenConns is the smallest pool the API runs on. The scheduler's tick holds one pooled
// connection in its lock transaction for the whole tick while each step of its work takes one more,
// one at a time, and no other code holds a connection while it waits for another (#1212). A pool of
// two therefore always lets every wait end; a pool of one deadlocks at the first tick. A new
// background loop that holds a connection the same way raises this by one.
const minDatabaseOpenConns = 2

// checkDatabasePool refuses an effective pool size from 1 up to minDatabaseOpenConns-1. It reads the
// merged value, after the YAML file and the environment overrides. Zero or less keeps database/sql's
// meaning of no limit. Only server startup applies it, not the healthcheck command.
func checkDatabasePool(cfg repository.Config) error {
	if cfg.MaxOpenConns > 0 && cfg.MaxOpenConns < minDatabaseOpenConns {
		return fmt.Errorf("DATABASE_MAX_OPEN_CONNS (database.max_open_conns) is %d; the API needs at least %d database connections", cfg.MaxOpenConns, minDatabaseOpenConns)
	}
	return nil
}

// runHealthcheck is the healthcheck subcommand: it loads the configuration as the server does,
// probes /readyz once, and returns the exit status.
func runHealthcheck(stderr io.Writer) int {
	config, err := loadConfig()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck: loading configuration: %v\n", err)
		return 1
	}
	url, err := healthcheckURL(config)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return 1
	}
	return health.RunHealthcheck(context.Background(), url, stderr)
}

// defaultConfig returns a Config with sensible defaults matching the values
// in config/config.yaml. This ensures the binary works without a config file
// when all required values are supplied via environment variables.
func defaultConfig() Config {
	var cfg Config
	cfg.Server.Host = "0.0.0.0"
	cfg.Server.Port = 8022
	cfg.Server.ReadTimeout = 30 * time.Second
	cfg.Server.WriteTimeout = 30 * time.Second
	cfg.Database.Port = 5432
	cfg.Database.SSLMode = "disable"
	cfg.Database.MaxOpenConns = 25
	cfg.Database.MaxIdleConns = 5
	cfg.Database.ConnMaxLifetime = 5 * time.Minute
	return cfg
}

// applyEnvOverrides overrides config.yaml values with environment variables when set.
// This allows Kubernetes pods to inject configuration via env vars without modifying config.yaml.
func applyEnvOverrides(config *Config) {
	// Server
	if v := os.Getenv("SERVER_HOST"); v != "" {
		config.Server.Host = v
	}
	if v := os.Getenv("SERVER_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			config.Server.Port = p
		}
	}
	if v := os.Getenv("SERVER_READ_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			config.Server.ReadTimeout = d
		}
	}
	if v := os.Getenv("SERVER_WRITE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			config.Server.WriteTimeout = d
		}
	}

	config.Server.MetricsAddr = os.Getenv("METRICS_ADDR")

	// Database
	if v := os.Getenv("DATABASE_HOST"); v != "" {
		config.Database.Host = v
	}
	if v := os.Getenv("DATABASE_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			config.Database.Port = p
		}
	}
	if v := os.Getenv("DATABASE_USER"); v != "" {
		config.Database.User = v
	}
	if v := os.Getenv("DATABASE_PASSWORD"); v != "" {
		config.Database.Password = v
	}
	if v := os.Getenv("DATABASE_NAME"); v != "" {
		config.Database.DBName = v
	}
	if v := os.Getenv("DATABASE_SSLMODE"); v != "" {
		config.Database.SSLMode = v
	}
	if v := os.Getenv("DATABASE_SCHEMA"); v != "" {
		config.Database.Schema = v
	}
	if v := os.Getenv("DATABASE_SSLROOTCERT"); v != "" {
		config.Database.SSLRootCert = v
	}
	if v := os.Getenv("DATABASE_SSLCERT"); v != "" {
		config.Database.SSLCert = v
	}
	if v := os.Getenv("DATABASE_SSLKEY"); v != "" {
		config.Database.SSLKey = v
	}
	if v := os.Getenv("DATABASE_MAX_OPEN_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			config.Database.MaxOpenConns = n
		}
	}
	if v := os.Getenv("DATABASE_MAX_IDLE_CONNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			config.Database.MaxIdleConns = n
		}
	}
	if v := os.Getenv("DATABASE_CONN_MAX_LIFETIME"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			config.Database.ConnMaxLifetime = d
		}
	}

	// Zitadel (also overridden later in main via os.Getenv, kept here for completeness)
	if v := os.Getenv("ZITADEL_ISSUER"); v != "" {
		config.Zitadel.Issuer = v
	}
	if v := os.Getenv("ZITADEL_API_CLIENT_ID"); v != "" {
		config.Zitadel.ClientID = v
	}
	if v := os.Getenv("ZITADEL_API_CLIENT_SECRET"); v != "" {
		config.Zitadel.ClientSecret = v
	}
}

// sync smoke test 1779753492

// configureAuditSchema passes database.schema (DATABASE_SCHEMA overrides it), `public` when unset,
// to models.SetAuditSchema.
func configureAuditSchema(cfg repository.Config) error {
	schema := cfg.Schema
	if schema == "" {
		schema = "public"
	}
	if err := models.SetAuditSchema(schema); err != nil {
		return fmt.Errorf("configuring the audit schema from database.schema: %w", err)
	}
	return nil
}

// platformAdminConfigFromEnv reads the platform administration settings; an invalid value stops
// the API at startup, with an error naming the variable.
func platformAdminConfigFromEnv() (platformadmin.Config, error) {
	return platformadmin.ConfigFromEnv()
}
