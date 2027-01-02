// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/storage"
	"github.com/stretchr/testify/require"
)

func TestStartupAzureConfigurationDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		setting string
		value   string
	}{
		{"STORAGE_AZURE_ACCOUNT", ""},
		{"STORAGE_BUCKET", ""},
		{"STORAGE_AZURE_ENDPOINT", "http://example.test"},
		{"STORAGE_AZURE_ENDPOINT", "https://example.test/?secret=private-value"},
		{"STORAGE_AZURE_ENDPOINT", "https://[malformed"},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			t.Setenv("STORAGE_BACKEND", "azure")
			t.Setenv("STORAGE_AZURE_ACCOUNT", "testaccount")
			t.Setenv("STORAGE_BUCKET", "testcontainer")
			t.Setenv("STORAGE_AZURE_ENDPOINT", "https://example.test")
			t.Setenv(tc.setting, tc.value)

			var azureClient storage.Client
			_, err := checkStartupStorage(t.Context(), objectstore.ConfigFromEnv(), nil, nil, &azureClient)
			require.ErrorContains(t, err, "storage sign-in refused")
			require.ErrorContains(t, err, tc.setting)
			require.NotContains(t, err.Error(), "private-value")
			require.NotContains(t, err.Error(), "\n")
		})
	}
}

func TestStartupS3ConfigurationDiagnostic(t *testing.T) {
	t.Setenv("STORAGE_BACKEND", "s3")
	t.Setenv("STORAGE_BUCKET", "testbucket")
	t.Setenv("STORAGE_ACCESS_KEY", "testkey")
	t.Setenv("STORAGE_SECRET_KEY", "private-value")
	t.Setenv("STORAGE_USE_SSL", "true")
	t.Setenv("STORAGE_FORCE_PATH_STYLE", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	t.Run("HTTPS endpoint reports its address", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(server.Close)
		caBundle := filepath.Join(t.TempDir(), "ca.pem")
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
		require.NoError(t, os.WriteFile(caBundle, cert, 0o600))
		t.Setenv("AWS_CA_BUNDLE", caBundle)
		t.Setenv("STORAGE_ENDPOINT", server.URL)

		var azureClient storage.Client
		_, err := checkStartupStorage(t.Context(), objectstore.ConfigFromEnv(), nil, nil, &azureClient)
		require.ErrorContains(t, err, "storage access denied")
		require.ErrorContains(t, err, fmt.Sprintf("address=%q", server.Listener.Addr()))
		require.NotContains(t, err.Error(), "private-value")
	})

	t.Run("HTTP endpoint conflicts with required TLS", func(t *testing.T) {
		t.Setenv("STORAGE_ENDPOINT", "http://minio.test:9000")

		var azureClient storage.Client
		_, err := checkStartupStorage(t.Context(), objectstore.ConfigFromEnv(), nil, nil, &azureClient)
		require.ErrorContains(t, err, "STORAGE_USE_SSL requires HTTPS")
		require.ErrorContains(t, err, `address="minio.test:9000"`)
		require.NotContains(t, err.Error(), "private-value")
	})
}

// slowBucket is an S3 bucket behind a slow link that holds one object, or none.
func slowBucket(t *testing.T, object string) (objectstore.Config, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(strings.Trim(r.URL.Path, "/"), "bucket")
		if key == "" {
			return
		}
		asked.Add(1)
		time.Sleep(100 * time.Millisecond)
		if object == "" || key != "/"+object {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return objectstore.Config{Backend: "s3", S3: storage.S3Config{
		Endpoint: strings.TrimPrefix(server.URL, "http://"), Region: "garage", Bucket: "bucket",
		AccessKeyID: "test", SecretAccessKey: "test-secret", ForcePathStyle: true,
	}}, &asked
}

// TestStartupSampleOverASlowLink: the sample has up to 65 objects. One after the other they take
// longer than the attempt, which would then blame the connection.
func TestStartupSampleOverASlowLink(t *testing.T) {
	keys := make([]string, 65)
	for i := range keys {
		keys[i] = fmt.Sprintf("object-%d", i)
	}
	check := func(cfg objectstore.Config) error {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		var azureClient storage.Client
		_, err := checkStartupStorage(ctx, cfg, keys, nil, &azureClient)
		return err
	}
	t.Run("no object is there", func(t *testing.T) {
		cfg, asked := slowBucket(t, "")
		require.ErrorContains(t, check(cfg), "storage does not match the database")
		require.EqualValues(t, len(keys), asked.Load())
	})
	t.Run("the last object is there", func(t *testing.T) {
		cfg, _ := slowBucket(t, keys[len(keys)-1])
		require.NoError(t, check(cfg))
	})
	t.Run("the first object ends the search", func(t *testing.T) {
		cfg, asked := slowBucket(t, keys[0])
		require.NoError(t, check(cfg))
		require.Less(t, int(asked.Load()), len(keys))
	})
	t.Run("the override asks for no object", func(t *testing.T) {
		cfg, asked := slowBucket(t, "")
		cfg.AllowMissingObjects = true
		require.NoError(t, check(cfg))
		require.Zero(t, asked.Load())
	})
}
