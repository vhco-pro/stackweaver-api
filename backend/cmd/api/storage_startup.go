// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/services/runtask"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storageverify"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"
)

const storageAttemptTimeout = 25 * time.Second

func openStorage(ctx context.Context, db *gorm.DB, cfg objectstore.Config, window time.Duration) (storage.Client, error) {
	deadline := time.Now().Add(window)
	requireExisting := cfg.S3.RequireExistingBucket
	var azureClient storage.Client
	var reported string // the cause the log already names
	var warned bool     // the log already names the catalogues left out
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, storageAttemptTimeout)
		keys, skipped, err := storageverify.NewestExpectedObjects(attempt, db, runtask.ProtectedPlanDeliveryEnabled())
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		if len(skipped) > 0 && !warned {
			warned = true
			logger.Warnf("Checking API storage: the database did not answer in time for %s", strings.Join(skipped, ", "))
		}
		// Only a database known to name no object allows the API to create the bucket.
		cfg.S3.RequireExistingBucket = requireExisting || len(keys) > 0 || len(skipped) > 0
		client, err := checkStartupStorage(attempt, cfg, keys, skipped, &azureClient)
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			if len(keys) == 0 && len(skipped) > 0 {
				logger.Warnf("Checking API storage: starting without comparing the stored objects with the database")
			}
			return client, nil
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, err
		}
		if failure, ok := errors.AsType[*storageError](err); ok && failure.cause != reported {
			reported = failure.cause
			logger.Warnf("Opening API storage: %v. Trying again for up to %d seconds", failure, int(math.Ceil(remaining.Seconds())))
		}
		timer := time.NewTimer(min(2*time.Second, remaining))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if time.Until(deadline) <= 0 {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
	}
}

// connectStorage opens and checks the container. Opening S3 already checks the bucket.
// Azure can reuse its client across attempts because opening it makes no requests.
func connectStorage(ctx context.Context, cfg objectstore.Config, azureClient *storage.Client) (storage.Client, error) {
	client := *azureClient
	if client == nil {
		var err error
		client, err = objectstore.Open(ctx, cfg)
		if err != nil {
			return nil, storageCause(cfg, err)
		}
	}
	if cfg.Backend == "azure" {
		*azureClient = client
		if err := client.Ping(ctx); err != nil {
			return nil, storageCause(cfg, err)
		}
	}
	return client, nil
}

// storageProbes is how many objects the start check asks for at once. One after the other, a sample
// that is missing altogether could outlast the attempt on a slow link.
const storageProbes = 8

// checkStartupStorage opens storage and looks for one of keys that exists. One checked object
// is enough to refuse storage that holds none; skipped only names what the check left out.
func checkStartupStorage(ctx context.Context, cfg objectstore.Config, keys, skipped []string, azureClient *storage.Client) (storage.Client, error) {
	client, err := connectStorage(ctx, cfg, azureClient)
	if err != nil || len(keys) == 0 || cfg.AllowMissingObjects {
		return client, err
	}
	found, err := anyObject(ctx, client, keys)
	if found {
		return client, nil
	}
	if err != nil {
		return nil, storageCause(cfg, err)
	}
	leftOut := ""
	if len(skipped) > 0 {
		leftOut = ", without " + strings.Join(skipped, ", ") + " because the database did not answer in time"
	}
	return nil, storageDiagnostic(cfg, "storage does not match the database", "", 0,
		fmt.Sprintf("checked %d objects%s. Set STORAGE_ALLOW_MISSING_OBJECTS=true to allow a start with missing objects", len(keys), leftOut))
}

// anyObject reports whether storage holds one of keys. The first object found or the first failure
// ends the search; an object found counts also when another request failed.
func anyObject(ctx context.Context, client storage.Client, keys []string) (bool, error) {
	var found atomic.Bool
	probes, probeCtx := errgroup.WithContext(ctx)
	probes.SetLimit(storageProbes)
	for _, key := range keys {
		if probeCtx.Err() != nil {
			break
		}
		probes.Go(func() error {
			_, err := client.Stat(probeCtx, key)
			if err == nil {
				found.Store(true)
				return errObjectFound
			}
			if errors.Is(err, storage.ErrNotFound) {
				return nil
			}
			return err
		})
	}
	err := probes.Wait()
	if found.Load() {
		return true, nil
	}
	if err == nil {
		err = ctx.Err()
	}
	return false, err
}

var errObjectFound = errors.New("object found")

// storageCause translates SDK errors without printing their request URLs, headers or bodies.
func storageCause(cfg objectstore.Config, err error) error {
	if errors.Is(err, storage.ErrS3HTTPSRequired) {
		return storageDiagnostic(cfg, "storage unreachable", "", 0, storage.ErrS3HTTPSRequired.Error())
	}
	var configErr *objectstore.SignInConfigError
	if errors.As(err, &configErr) {
		return storageDiagnostic(cfg, "storage sign-in refused", "", 0, configErr.Error())
	}
	var identityErr *azidentity.AuthenticationFailedError
	if errors.As(err, &identityErr) {
		if identityErr.RawResponse == nil {
			return storageDiagnostic(cfg, "storage unreachable", "", 0, "check the connection to the Azure identity service")
		}
		status := identityErr.RawResponse.StatusCode
		cause := "storage sign-in refused"
		if status >= http.StatusInternalServerError {
			cause = "storage unreachable"
		}
		var response struct {
			Code string `json:"error"`
		}
		if body, readErr := runtime.Payload(identityErr.RawResponse); readErr == nil {
			_ = json.Unmarshal(body, &response)
		}
		return storageDiagnostic(cfg, cause, response.Code, status, "check the Azure workload identity")
	}

	code, status := storageResponse(err)
	switch {
	case status >= http.StatusInternalServerError:
		return storageDiagnostic(cfg, "storage unreachable", code, status, "")
	case cfg.Backend == "azure" && (code == "AuthenticationFailed" || code == "InvalidAuthenticationInfo"):
		return storageDiagnostic(cfg, "storage sign-in refused", code, status, "check the account key or workload identity")
	case code == "NoSuchBucket" || code == "ContainerNotFound" || status == http.StatusNotFound:
		return storageDiagnostic(cfg, "storage container missing", code, status, "")
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		hint := ""
		if cfg.Backend != "azure" {
			hint = "check bucket and object permissions or the access key"
		}
		return storageDiagnostic(cfg, "storage access denied", code, status, hint)
	default:
		return storageDiagnostic(cfg, "storage unreachable", code, status, "")
	}
}

func storageResponse(err error) (code string, status int) {
	var azureErr *azcore.ResponseError
	if errors.As(err, &azureErr) {
		return azureErr.ErrorCode, azureErr.StatusCode
	}
	var s3Response *smithyhttp.ResponseError
	if errors.As(err, &s3Response) {
		status = s3Response.HTTPStatusCode()
	}
	var s3Err smithy.APIError
	if errors.As(err, &s3Err) {
		code = s3Err.ErrorCode()
	}
	return code, status
}

var storageErrorCode = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// storageError is one line with one of the five causes and what an operator needs to find it. It never
// holds a credential.
type storageError struct{ cause, detail string }

func (e *storageError) Error() string { return e.cause + e.detail }

func storageDiagnostic(cfg objectstore.Config, cause, code string, status int, hint string) error {
	backend, address, container := "s3", cfg.S3.Endpoint, cfg.S3.Bucket
	switch cfg.Backend {
	case "", "s3", "minio":
		if address == "" {
			address = "s3." + cfg.S3.Region + ".amazonaws.com"
		}
		if !strings.Contains(address, "://") {
			address = "http://" + address
		}
	case "azure":
		backend, address, container = "azure", cfg.AzureEndpoint, cfg.AzureContainer
	default:
		backend = "unknown"
		hint = "check STORAGE_BACKEND"
	}
	host := "unconfigured"
	if endpoint, err := url.Parse(address); err == nil && endpoint.Hostname() != "" {
		host = endpoint.Host
	}
	if !storageErrorCode.MatchString(code) {
		code = "none"
		if status != 0 {
			code = strconv.Itoa(status)
		}
	}
	if hint != "" {
		hint = ". " + hint
	}
	return &storageError{cause: cause, detail: fmt.Sprintf(" (backend=%s address=%q container=%q code=%s)%s", backend, host, container, code, hint)}
}
