// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/services/objectstore"
	"github.com/michielvha/stackweaver/core/dbtest"
	"github.com/michielvha/stackweaver/core/dbtest/testschema"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/storageverify"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// The causes of a refused start, as D4 of the Azure storage plan names them.
const (
	causeUnreachable  = "storage unreachable"
	causeSignIn       = "storage sign-in refused"
	causeAccessDenied = "storage access denied"
	causeMissing      = "storage container missing"
	causeMismatch     = "storage does not match the database"
)

var storageCauses = []string{causeUnreachable, causeSignIn, causeAccessDenied, causeMissing, causeMismatch}

// attemptLimit is the most one attempt may take once the window has ended: 60 seconds of retries
// and this stay within the 90 seconds a start may take before it gives up.
const attemptLimit = 30 * time.Second

// TestOpenStorage covers the start check on a database of its own, because the check reads the whole
// database. Every case starts without rows and removes those it adds.
func TestOpenStorage(t *testing.T) {
	trustStorageEmulators(t)
	db := dbtest.Throwaway(t, "sw_storage_start_", &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	require.NoError(t, testschema.Ensure(db))

	for _, backend := range []storageBackend{newS3Backend(t), newAzureBackend(t)} {
		t.Run(backend.name, func(t *testing.T) {
			testStorageWithoutRows(t, db, backend)
			testStorageRowKinds(t, db, backend)
			testStorageMismatch(t, db, backend)
			testStorageSlowDatabase(t, db, backend)
			testStorageRefusals(t, db, backend)
		})
	}
	testAzureSignIn(t, db)
	testStorageTiming(t, db)
}

// testStorageWithoutRows is a first installation.
func testStorageWithoutRows(t *testing.T, db *gorm.DB, backend storageBackend) {
	t.Run("no rows, container exists", func(t *testing.T) {
		name := backend.create(t)
		expectStorageOpens(t, db, backend.config(t, name, nil))
	})
	t.Run("no rows, no container", func(t *testing.T) {
		name := backend.newName(t)
		cfg := backend.config(t, name, nil)
		if backend.createsMissing {
			expectStorageOpens(t, db, cfg)
			if !backend.exists(t, name) {
				t.Error("the first start created no bucket")
			}
			return
		}
		expectStorageRefused(t, db, cfg, causeMissing, name)
		if backend.exists(t, name) {
			t.Error("the start created a container")
		}
	})
	t.Run("only run logs, no container", func(t *testing.T) {
		f := newStorageRows(t, db)
		now := time.Now()
		run := &models.Run{
			WorkspaceID: f.workspace.ID, Status: models.RunStatusErrored,
			Operation: models.RunOperationPlanOnly, StartedAt: &now, ApplyStartedAt: &now,
		}
		createVerifyRow(t, db, run, &run.ID)
		name := backend.newName(t)
		cfg := backend.config(t, name, nil)
		if backend.createsMissing {
			expectStorageOpens(t, db, cfg)
			return
		}
		expectStorageRefused(t, db, cfg, causeMissing, name)
	})
}

// storageRowKind is one kind of row that names an object. seed adds the row and returns the key.
type storageRowKind struct {
	name  string
	kinds []string // the kinds of storageverify the row stands for
	seed  func(*testing.T, storageRows) string
}

// testStorageRowKinds adds one row of each kind on its own. It must keep the API from creating a
// bucket, and its object must be enough to recognize the storage.
func testStorageRowKinds(t *testing.T, db *gorm.DB, backend storageBackend) {
	covered := map[string]bool{
		"held":       true, // names no object
		"kept-state": true, // the same row as kept-state-part
		"plan-log":   true, // a run log may be absent
		"apply-log":  true,
	}
	for _, kind := range storageRowKinds {
		for _, k := range kind.kinds {
			covered[k] = true
		}
		t.Run("one row: "+kind.name, func(t *testing.T) {
			key := kind.seed(t, newStorageRows(t, db))
			missing := backend.newName(t)
			expectStorageRefused(t, db, backend.config(t, missing, nil), causeMissing, missing)
			if backend.exists(t, missing) {
				t.Error("the start created a container although the database names an object")
			}
			name := backend.create(t)
			cfg := backend.config(t, name, nil)
			expectStorageRefused(t, db, cfg, causeMismatch, name)
			backend.put(t, name, key)
			expectStorageOpens(t, db, cfg)
		})
	}
	for _, kind := range storageverify.Kinds {
		if !covered[kind] {
			t.Errorf("storage verify knows the kind %q, which no case here covers", kind)
		}
	}
}

func testStorageMismatch(t *testing.T, db *gorm.DB, backend storageBackend) {
	t.Run("rows of another storage", func(t *testing.T) {
		f := newStorageRows(t, db)
		var keys []string // oldest first
		for version := 1; version <= 6; version++ {
			keys = append(keys, f.state(t, version))
		}
		name := backend.create(t)
		backend.put(t, name, "workspaces/another/state/1.json")
		cfg := backend.config(t, name, nil)
		allowed := backend.config(t, name, map[string]string{"STORAGE_ALLOW_MISSING_OBJECTS": "true"})

		message := expectStorageRefused(t, db, cfg, causeMismatch, name)
		require.Contains(t, message, "STORAGE_ALLOW_MISSING_OBJECTS")
		require.Regexp(t, `\b5 .*object`, message, "the message gives the number of objects checked")
		expectStorageOpens(t, db, allowed)

		backend.put(t, name, keys[0])
		expectStorageRefused(t, db, cfg, causeMismatch, name) // only the five newest count
		backend.put(t, name, keys[2])
		expectStorageOpens(t, db, cfg) // some newer objects are missing, but it is the right storage
	})
	t.Run("override does not create a container", func(t *testing.T) {
		newStorageRows(t, db).state(t, 1)
		name := backend.newName(t)
		cfg := backend.config(t, name, map[string]string{"STORAGE_ALLOW_MISSING_OBJECTS": "true"})
		expectStorageRefused(t, db, cfg, causeMissing, name)
		if backend.exists(t, name) {
			t.Error("the start created a container")
		}
	})
}

// testStorageSlowDatabase leaves out kinds that do not answer in time. That is an exception only while
// nothing could be checked. testStorageWithoutRows has the case where every kind answers without rows.
func testStorageSlowDatabase(t *testing.T, db *gorm.DB, backend storageBackend) {
	t.Run("nothing could be checked", func(t *testing.T) {
		lockTables(t, db, "state_versions")
		missing := backend.newName(t)
		expectStorageRefused(t, db, backend.config(t, missing, nil), causeMissing, missing)
		if backend.exists(t, missing) {
			t.Error("the start created a container although it could not ask for every kind")
		}
		var log bytes.Buffer
		logger.InitWithOptions(logger.Options{Output: &log})
		t.Cleanup(func() { logger.Init("") })
		expectStorageOpens(t, db, backend.config(t, backend.create(t), nil))
		require.Contains(t, log.String(), "did not answer in time for state")
		require.Contains(t, log.String(), "without comparing the stored objects with the database")
	})
	t.Run("old plans left out, every state missing", func(t *testing.T) {
		key := newStorageRows(t, db).state(t, 1)
		lockTables(t, db, "runs")
		name := backend.create(t)
		cfg := backend.config(t, name, nil)
		message := expectStorageRefused(t, db, cfg, causeMismatch, name)
		require.Contains(t, message, "checked 1 objects")
		require.Contains(t, message, "legacy saved plans", "the message names what was left out")
		backend.put(t, name, key)
		expectStorageOpens(t, db, cfg)
	})
}

func testStorageRefusals(t *testing.T, db *gorm.DB, backend storageBackend) {
	t.Run("closed port", func(t *testing.T) {
		listener := listenLoopback(t)
		address := listener.Addr().String()
		require.NoError(t, listener.Close())
		expectStorageRefused(t, db, backend.at(t, address, "container"), causeUnreachable, address)
	})
	t.Run("name does not resolve", func(t *testing.T) {
		address := "storage.invalid:443"
		expectStorageRefused(t, db, backend.at(t, address, "container"), causeUnreachable, "storage.invalid")
	})
	t.Run("certificate not trusted", func(t *testing.T) {
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.TLS = &tls.Config{Certificates: []tls.Certificate{selfSignedStorageCertificate(t)}, MinVersion: tls.VersionTLS12}
		server.StartTLS()
		t.Cleanup(server.Close)
		address := server.Listener.Addr().String()
		cfg := backend.at(t, address, "container")
		cfg.S3.UseSSL = true
		expectStorageRefused(t, db, cfg, causeUnreachable, address)
	})
	t.Run("everything forbidden", func(t *testing.T) {
		address := newForbiddenStorage(t, backend, "AuthorizationPermissionMismatch", false)
		expectStorageRefused(t, db, backend.at(t, address, "container"), causeAccessDenied, address)
	})
	t.Run("reading objects forbidden", func(t *testing.T) {
		newStorageRows(t, db).state(t, 1)
		address := newForbiddenStorage(t, backend, "AuthorizationPermissionMismatch", true)
		expectStorageRefused(t, db, backend.at(t, address, "container"), causeAccessDenied, address)
	})
	t.Run("wrong key", func(t *testing.T) {
		name := backend.create(t)
		cfg := backend.config(t, name, backend.wrongKey)
		message := expectStorageRefused(t, db, cfg, backend.wrongKeyCause, name)
		require.Contains(t, message, "key", "the message names the key as a possible reason")
	})
}

func testAzureSignIn(t *testing.T, db *gorm.DB) {
	backend := newAzureBackend(t)
	// Azurite answers a wrong key with 400 InvalidAuthenticationInfo, and Azure with this.
	t.Run("azure key refused by Azure", func(t *testing.T) {
		address := newForbiddenStorage(t, backend, "AuthenticationFailed", false)
		message := expectStorageRefused(t, db, backend.at(t, address, "container"), causeSignIn, address)
		require.Contains(t, message, "AuthenticationFailed", "the message gives the service's error code")
	})
	t.Run("azure workload identity", func(t *testing.T) {
		name := backend.create(t)
		withoutKey := map[string]string{"STORAGE_AZURE_ACCOUNT_KEY": ""}
		identity := []string{"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST"}
		t.Run("variables missing", func(t *testing.T) {
			for _, variable := range identity {
				t.Setenv(variable, "")
			}
			message := expectStorageRefused(t, db, backend.config(t, name, withoutKey), causeSignIn, name)
			for _, variable := range identity {
				require.Contains(t, message, variable)
			}
		})
		t.Run("token refused", func(t *testing.T) {
			token := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"nobody"}`)) + ".x" //nolint:gosec // G101: a token nobody trusts
			file := filepath.Join(t.TempDir(), "token")
			require.NoError(t, os.WriteFile(file, []byte(token), 0o600))
			t.Setenv("AZURE_CLIENT_ID", uuid.NewString())
			t.Setenv("AZURE_TENANT_ID", uuid.NewString())
			t.Setenv("AZURE_FEDERATED_TOKEN_FILE", file)
			t.Setenv("AZURE_AUTHORITY_HOST", storageTestEnv(t, "AZURE_TEST_IDENTITY_URL")+"/")
			message := expectStorageRefused(t, db, backend.config(t, name, withoutKey), causeSignIn, name)
			require.NotContains(t, message, token)
		})
	})
}

// testStorageTiming runs the cases that wait side by side. Each works on a first installation, so
// none adds a row the others would see.
func testStorageTiming(t *testing.T, db *gorm.DB) {
	type timing struct {
		name string
		run  func(*testing.T)
	}
	var cases []timing
	for _, backend := range []storageBackend{newS3Backend(t), newAzureBackend(t)} {
		name := backend.create(t)

		const late = 20 * time.Second
		relay := newLateRelay(t, backend.address, late)
		lateConfig := backend.at(t, relay, name)
		cases = append(cases, timing{backend.name + " appears after 20 seconds", func(t *testing.T) {
			started := time.Now()
			client, err := openStorage(t.Context(), db, lateConfig, time.Minute)
			require.NoError(t, err)
			require.NoError(t, client.Ping(t.Context()))
			if took := time.Since(started); took < late || took > late+15*time.Second {
				t.Errorf("the start took %v, want soon after %v", took, late)
			}
		}})

		silent := backend.at(t, newSilentServer(t), name)
		cases = append(cases, timing{backend.name + " never answers", func(t *testing.T) {
			started := time.Now()
			_, err := openStorage(t.Context(), db, silent, time.Second)
			require.ErrorContains(t, err, causeUnreachable)
			if took := time.Since(started); took > time.Second+attemptLimit {
				t.Errorf("the start gave up after %v, want at most %v", took, time.Second+attemptLimit)
			}
		}}, timing{backend.name + " stops with the API", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			started := time.Now()
			_, err := openStorage(ctx, db, silent, time.Minute)
			require.Error(t, err)
			if took := time.Since(started); took < time.Second || took > 6*time.Second {
				t.Errorf("the start ended after %v, want soon after the stop signal at 1s", took)
			}
		}})

		refused := backend.at(t, newLateRelay(t, backend.address, time.Hour), name)
		cases = append(cases, timing{backend.name + " retries for the whole window", func(t *testing.T) {
			const window = 7 * time.Second
			started := time.Now()
			_, err := openStorage(t.Context(), db, refused, window)
			require.ErrorContains(t, err, causeUnreachable)
			if took := time.Since(started); took < window-2*time.Second || took > window+attemptLimit {
				t.Errorf("the start gave up after %v, want about %v", took, window)
			}
		}})
	}
	t.Run("timing", func(t *testing.T) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				c.run(t)
			})
		}
	})
}

// expectStorageOpens starts with one attempt and uses the client it gets.
func expectStorageOpens(t *testing.T, db *gorm.DB, cfg objectstore.Config) {
	t.Helper()
	client, err := openStorage(t.Context(), db, cfg, 0)
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NoError(t, client.Ping(t.Context()))
}

// expectStorageRefused starts with one attempt and returns the message. It names this cause and no
// other, the backend and the given part of the address or container, on one line without a secret.
func expectStorageRefused(t *testing.T, db *gorm.DB, cfg objectstore.Config, cause, names string) string {
	t.Helper()
	var log bytes.Buffer
	logger.InitWithOptions(logger.Options{Output: &log})
	client, err := openStorage(t.Context(), db, cfg, 0)
	logger.Init("")
	require.Error(t, err)
	require.Nil(t, client)
	message := err.Error()
	for _, c := range storageCauses {
		require.Equal(t, c == cause, strings.Contains(message, c), "want the cause %q alone in %q", cause, message)
	}
	require.Contains(t, message, names)
	require.Contains(t, message, cfg.Backend)
	require.NotContains(t, message, "\n", "the cause is one log line")
	for _, name := range []string{"STORAGE_SECRET_KEY", "STORAGE_AZURE_ACCOUNT_KEY"} {
		if secret := os.Getenv(name); secret != "" {
			require.NotContains(t, message, secret)
			require.NotContains(t, log.String(), secret)
		}
	}
	return message
}

// storageBackend is one real store of scripts/azure-storage-emulators.sh.
type storageBackend struct {
	name           string
	createsMissing bool
	address        string            // host and port
	env            map[string]string // the settings that reach it, without the bucket
	addressSetting func(address string) (name, value string)
	wrongKey       map[string]string
	wrongKeyCause  string

	createContainer func(ctx context.Context, name string) error
	deleteContainer func(ctx context.Context, name string) error
	containerExists func(ctx context.Context, name string) (bool, error)
}

func newS3Backend(t *testing.T) storageBackend {
	t.Helper()
	address := storageTestEnv(t, "TEST_STORAGE_ENDPOINT")
	region := storageTestEnv(t, "TEST_STORAGE_REGION")
	id, secret := storageTestEnv(t, "TEST_STORAGE_ACCESS_KEY"), storageTestEnv(t, "TEST_STORAGE_SECRET_KEY")
	sdk := s3.New(s3.Options{
		BaseEndpoint: aws.String("http://" + address), Region: region, UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(id, secret, ""),
	})
	return storageBackend{
		name: "s3", createsMissing: true, address: address,
		env: map[string]string{
			"STORAGE_BACKEND": "s3", "STORAGE_ENDPOINT": address, "STORAGE_REGION": region, "STORAGE_ACCESS_KEY": id,
			"STORAGE_SECRET_KEY": secret, "STORAGE_USE_SSL": "false", "STORAGE_FORCE_PATH_STYLE": "true",
		},
		addressSetting: func(address string) (string, string) { return "STORAGE_ENDPOINT", address },
		wrongKey:       map[string]string{"STORAGE_SECRET_KEY": strings.Repeat("0", 64)},
		// S3 answers the bucket request with a bare 403 in both cases.
		wrongKeyCause: causeAccessDenied,
		createContainer: func(ctx context.Context, name string) error {
			_, err := sdk.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &name})
			return err
		},
		deleteContainer: func(ctx context.Context, name string) error {
			objects, err := sdk.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: &name})
			if _, ok := errors.AsType[*types.NoSuchBucket](err); ok {
				return nil
			}
			if err != nil {
				return err
			}
			for _, object := range objects.Contents {
				if _, err := sdk.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &name, Key: object.Key}); err != nil {
					return err
				}
			}
			_, err = sdk.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: &name})
			return err
		},
		containerExists: func(ctx context.Context, name string) (bool, error) {
			_, err := sdk.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &name})
			if _, ok := errors.AsType[*types.NotFound](err); ok {
				return false, nil
			}
			return err == nil, err
		},
	}
}

func newAzureBackend(t *testing.T) storageBackend {
	t.Helper()
	endpoint := storageTestEnv(t, "AZURE_TEST_BLOB_ENDPOINT")
	account, key := storageTestEnv(t, "AZURE_TEST_ACCOUNT"), storageTestEnv(t, "AZURE_TEST_ACCOUNT_KEY")
	parsed, err := url.Parse(endpoint)
	require.NoError(t, err)
	credential, err := azblob.NewSharedKeyCredential(account, key)
	require.NoError(t, err)
	sdk, err := azblob.NewClientWithSharedKeyCredential(endpoint, credential, &azblob.ClientOptions{
		ClientOptions: azcore.ClientOptions{Transport: http.DefaultClient},
	})
	require.NoError(t, err)
	return storageBackend{
		name: "azure", address: parsed.Host,
		env: map[string]string{
			"STORAGE_BACKEND": "azure", "STORAGE_AZURE_ACCOUNT": account, "STORAGE_AZURE_ENDPOINT": endpoint,
			"STORAGE_AZURE_ACCOUNT_KEY": key,
		},
		addressSetting: func(address string) (string, string) {
			return "STORAGE_AZURE_ENDPOINT", "https://" + address + parsed.Path
		},
		wrongKey:      map[string]string{"STORAGE_AZURE_ACCOUNT_KEY": base64.StdEncoding.EncodeToString(make([]byte, 64))},
		wrongKeyCause: causeSignIn,
		createContainer: func(ctx context.Context, name string) error {
			_, err := sdk.CreateContainer(ctx, name, nil)
			return err
		},
		deleteContainer: func(ctx context.Context, name string) error {
			_, err := sdk.DeleteContainer(ctx, name, nil)
			if bloberror.HasCode(err, bloberror.ContainerNotFound) {
				return nil
			}
			return err
		},
		containerExists: func(ctx context.Context, name string) (bool, error) {
			_, err := sdk.ServiceClient().NewContainerClient(name).GetProperties(ctx, nil)
			if bloberror.HasCode(err, bloberror.ContainerNotFound) {
				return false, nil
			}
			return err == nil, err
		},
	}
}

// newName returns the name of a container that does not exist, and removes it if a start made it.
func (b storageBackend) newName(t *testing.T) string {
	t.Helper()
	name := "storagestart-" + strings.ToLower(rand.Text())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
		defer cancel()
		if err := b.deleteContainer(ctx, name); err != nil {
			t.Errorf("removing %q: %v", name, err)
		}
	})
	return name
}

func (b storageBackend) create(t *testing.T) string {
	t.Helper()
	name := b.newName(t)
	require.NoError(t, b.createContainer(t.Context(), name))
	return name
}

func (b storageBackend) exists(t *testing.T, name string) bool {
	t.Helper()
	exists, err := b.containerExists(t.Context(), name)
	require.NoError(t, err)
	return exists
}

func (b storageBackend) put(t *testing.T, name, key string) {
	t.Helper()
	client, err := objectstore.Open(t.Context(), b.config(t, name, nil))
	require.NoError(t, err)
	require.NoError(t, client.Put(t.Context(), key, []byte("x")))
}

// at is a configuration for the same backend at another address.
func (b storageBackend) at(t *testing.T, address, name string) objectstore.Config {
	t.Helper()
	setting, value := b.addressSetting(address)
	return b.config(t, name, map[string]string{setting: value})
}

// config reads the settings the way the API does, with nothing left of the caller's own.
func (b storageBackend) config(t *testing.T, name string, change map[string]string) objectstore.Config {
	t.Helper()
	env := maps.Clone(b.env)
	env["STORAGE_BUCKET"] = name
	maps.Copy(env, change)
	for _, variable := range []string{
		"STORAGE_BACKEND", "STORAGE_ENDPOINT", "STORAGE_REGION", "STORAGE_ACCESS_KEY", "STORAGE_SECRET_KEY",
		"STORAGE_USE_SSL", "STORAGE_FORCE_PATH_STYLE", "STORAGE_BUCKET", "STORAGE_AZURE_ACCOUNT",
		"STORAGE_AZURE_ENDPOINT", "STORAGE_AZURE_ACCOUNT_KEY", "STORAGE_ALLOW_MISSING_OBJECTS",
	} {
		t.Setenv(variable, env[variable])
	}
	return objectstore.ConfigFromEnv()
}

func storageTestEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required. Run with scripts/azure-storage-emulators.sh.", name)
	}
	return value
}

// trustStorageEmulators lets the Azure client, which starts from http.DefaultTransport, trust the
// emulators' certificate and that of httptest servers, and reach the identity stub under the name
// the sign-in library asks about an unknown authority.
func trustStorageEmulators(t *testing.T) {
	t.Helper()
	pem, err := os.ReadFile(storageTestEnv(t, "AZURE_TEST_CA_FILE")) //nolint:gosec // G304: the harness names its own file
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(pem))
	server := httptest.NewTLSServer(http.NotFoundHandler())
	roots.AddCert(server.Certificate())
	server.Close()
	stub, err := url.Parse(storageTestEnv(t, "AZURE_TEST_IDENTITY_URL"))
	require.NoError(t, err)

	original := http.DefaultTransport
	transport := original.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "login.microsoftonline.com:443" {
			address = stub.Host
		}
		return dialer.DialContext(ctx, network, address)
	}
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = original
		transport.CloseIdleConnections()
	})
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

// newLateRelay passes connections on to target, but drops each one until delay has passed.
func newLateRelay(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	listener := listenLoopback(t)
	ready := time.Now().Add(delay)
	ctx, cancel := context.WithCancel(context.WithoutCancel(t.Context()))
	t.Cleanup(cancel)
	go func() {
		var dialer net.Dialer
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			if time.Now().Before(ready) {
				_ = client.Close()
				continue
			}
			upstream, err := dialer.DialContext(ctx, "tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			closeBoth := sync.OnceFunc(func() {
				_ = client.Close()
				_ = upstream.Close()
			})
			context.AfterFunc(ctx, closeBoth)
			for _, pair := range [][2]net.Conn{{client, upstream}, {upstream, client}} {
				go func() {
					defer closeBoth()
					_, _ = io.Copy(pair[0], pair[1])
				}()
			}
		}
	}()
	return listener.Addr().String()
}

// newSilentServer accepts connections and never answers.
func newSilentServer(t *testing.T) string {
	t.Helper()
	listener := listenLoopback(t)
	go func() {
		var connections []net.Conn
		defer func() {
			for _, connection := range connections {
				_ = connection.Close()
			}
		}()
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			connections = append(connections, connection)
		}
	}()
	return listener.Addr().String()
}

// newForbiddenStorage is a store that refuses every request with 403, or only those for an object.
func newForbiddenStorage(t *testing.T, backend storageBackend, azureCode string, listingAllowed bool) string {
	t.Helper()
	azure := backend.name == "azure"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if azure && listingAllowed && req.URL.Query().Get("comp") == "list" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, "<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>")
			return
		}
		if !azure && listingAllowed && strings.Trim(req.URL.Path, "/") == "container" {
			w.Header().Set("Content-Type", "application/xml")
			if req.Method != http.MethodHead {
				_, _ = io.WriteString(w, "<ListBucketResult><KeyCount>0</KeyCount></ListBucketResult>")
			}
			return
		}
		if azure {
			w.Header().Set("X-Ms-Error-Code", azureCode)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	if azure {
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// selfSignedStorageCertificate is one that nothing trusts.
func selfSignedStorageCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// storageRows is an organization with a project and a workspace, which name no object themselves.
type storageRows struct {
	db        *gorm.DB
	org       *models.Organization
	project   *models.Project
	workspace *models.Workspace
}

func newStorageRows(t *testing.T, db *gorm.DB) storageRows {
	t.Helper()
	f := storageRows{db: db, org: &models.Organization{Name: "storage-start-" + uuid.NewString()}}
	createVerifyRow(t, db, f.org, &f.org.ID)
	f.project = &models.Project{Name: "storage", OrganizationID: f.org.ID}
	createVerifyRow(t, db, f.project, &f.project.ID)
	f.workspace = &models.Workspace{Name: "storage", ProjectID: f.project.ID}
	createVerifyRow(t, db, f.workspace, &f.workspace.ID)
	return f
}

// state adds a state version, each newer than the one before, and returns its key.
func (f storageRows) state(t *testing.T, version int) string {
	t.Helper()
	row := &models.StateVersion{
		WorkspaceID: f.workspace.ID, Version: version, CreatedAt: time.Now().Add(time.Duration(version-10) * time.Hour),
	}
	createVerifyRow(t, f.db, row, &row.ID)
	return row.ObjectKey()
}

func (f storageRows) run(t *testing.T, change func(*models.Run)) *models.Run {
	t.Helper()
	run := &models.Run{WorkspaceID: f.workspace.ID, Status: models.RunStatusPlanned, Operation: models.RunOperationPlanAndApply, Attempt: 1}
	if change != nil {
		change(run)
	}
	createVerifyRow(t, f.db, run, &run.ID)
	return run
}

func (f storageRows) plan(t *testing.T, modules []byte) *models.RunnerPlanArtifact {
	t.Helper()
	run := f.run(t, nil)
	input := &models.RunnerPlanInput{RunID: run.ID, Attempt: 1, WorkspaceID: f.workspace.ID}
	createVerifyRow(t, f.db, input, &input.ID)
	plan := &models.RunnerPlanArtifact{
		ID: uuid.New(), RunID: run.ID, Attempt: 1, InputID: input.ID, Digest: storageDigest[:], SizeBytes: 1, ModulesDigest: modules,
	}
	createVerifyRow(t, f.db, plan, &plan.ID)
	return plan
}

func (f storageRows) playbook(t *testing.T, change func(*models.AnsiblePlaybook)) *models.AnsiblePlaybook {
	t.Helper()
	playbook := &models.AnsiblePlaybook{ProjectID: f.project.ID, Name: "storage"}
	if change != nil {
		change(playbook)
	}
	createVerifyRow(t, f.db, playbook, &playbook.ID)
	return playbook
}

func (f storageRows) providerVersion(t *testing.T) *models.ProviderVersion {
	t.Helper()
	provider := &models.Provider{OrganizationID: f.org.ID, Name: "storage", Namespace: f.org.Name}
	createVerifyRow(t, f.db, provider, &provider.ID)
	version := &models.ProviderVersion{
		ProviderID: provider.ID, Version: "1.0.0",
		ShasumsPath: "providers/storage/1.0.0/SHA256SUMS", ShasumsSigPath: "providers/storage/1.0.0/SHA256SUMS.sig",
	}
	createVerifyRow(t, f.db, version, &version.ID)
	return version
}

var storageDigest = sha256.Sum256([]byte("x"))

var storageRowKinds = []storageRowKind{
	{"state version", []string{"state"}, func(t *testing.T, f storageRows) string { return f.state(t, 1) }},
	{"state publication", []string{"state-publication"}, func(t *testing.T, f storageRows) string {
		row := &models.StatePublication{
			ID: uuid.New(), WorkspaceID: f.workspace.ID, OwnerKind: "storage-start", OwnerID: uuid.New(),
			Digest: storageDigest[:], EvidenceDigest: storageDigest[:], EvidenceID: "storage-start", Size: 1, CreatedAt: time.Now(),
		}
		createVerifyRow(t, f.db, row, &row.ID)
		return row.ObjectKey()
	}},
	{"kept state", []string{"kept-state-part"}, func(t *testing.T, f storageRows) string {
		row := &models.KeptState{
			OrganizationID: f.org.ID, WorkspaceID: f.workspace.ID, RunID: "run-storage-start", Attempt: 1,
			Digest: storageDigest[:], SizeBytes: 1, Parts: 1, Reason: "storage-start", Status: models.KeptStateKept,
		}
		createVerifyRow(t, f.db, row, &row.ID)
		return models.KeptStatePartKey(f.workspace.ID, row.ID, 0)
	}},
	{"configuration", []string{"configuration"}, func(t *testing.T, f storageRows) string {
		row := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusUploaded}
		createVerifyRow(t, f.db, row, &row.ID)
		return row.TarballKey()
	}},
	{"preparation source", []string{"preparation-source"}, func(t *testing.T, f storageRows) string {
		cv := &models.ConfigurationVersion{WorkspaceID: f.workspace.ID, Status: models.ConfigurationVersionStatusFetching}
		createVerifyRow(t, f.db, cv, &cv.ID)
		row := &models.Preparation{ConfigurationVersionID: &cv.ID, SourceArchiveKey: models.ConfigurationCaptureKey(cv.ID, uuid.NewString())}
		createVerifyRow(t, f.db, row, &row.ID)
		return row.SourceArchiveKey
	}},
	{"saved plan", []string{"saved-plan"}, func(t *testing.T, f storageRows) string {
		return f.plan(t, nil).ObjectKey()
	}},
	{"modules of a saved plan", []string{"plan-modules"}, func(t *testing.T, f storageRows) string {
		plan := f.plan(t, storageDigest[:])
		return models.PlanModulesObjectKey(plan.RunID, plan.Attempt, hex.EncodeToString(storageDigest[:]))
	}},
	{"saved plan of an older run", []string{"saved-plan"}, func(t *testing.T, f storageRows) string {
		now := time.Now()
		return models.RunPlanFileKey(f.run(t, func(run *models.Run) { run.PlanCompletedAt = &now }).ID)
	}},
	{"private plan", []string{"private-plan"}, func(t *testing.T, f storageRows) string {
		digest := hex.EncodeToString(storageDigest[:])
		run := f.run(t, func(run *models.Run) { run.PlanJSONDigest = digest })
		return models.RunPrivatePlanJSONKey(run.ID, digest)
	}},
	{"playbook snapshot", []string{"playbook-snapshot"}, func(t *testing.T, f storageRows) string {
		now := time.Now()
		row := &models.PlaybookSnapshotUpload{
			ID: uuid.New(), PlaybookID: f.playbook(t, nil).ID, WorkItemID: "storage-start", Attempt: 1, Sequence: 1,
			Commit: "storage", SizeBytes: 1, SHA256: hex.EncodeToString(storageDigest[:]), StoredAt: &now,
		}
		createVerifyRow(t, f.db, row, &row.ID)
		return ansible.PlaybookCaptureKey(row.PlaybookID, row.ID)
	}},
	{"playbook snapshot at the older key", []string{"playbook-snapshot"}, func(t *testing.T, f storageRows) string {
		now := time.Now()
		return ansible.PlaybookSnapshotKey(f.playbook(t, func(p *models.AnsiblePlaybook) { p.CachedAt = &now }).ID)
	}},
	{"module version", []string{"module-archive"}, func(t *testing.T, f storageRows) string {
		module := &models.Module{OrganizationID: f.org.ID, Name: "storage", Provider: "test"}
		createVerifyRow(t, f.db, module, &module.ID)
		row := &models.ModuleVersion{ModuleID: module.ID, Version: "1.0.0", TarballPath: "modules/storage/1.0.0.tar.gz"}
		createVerifyRow(t, f.db, row, &row.ID)
		return row.TarballPath
	}},
	{"provider checksums", []string{"provider-checksums"}, func(t *testing.T, f storageRows) string {
		return f.providerVersion(t).ShasumsPath
	}},
	{"provider signature", []string{"provider-signature"}, func(t *testing.T, f storageRows) string {
		return f.providerVersion(t).ShasumsSigPath
	}},
	{"provider binary", []string{"provider-binary"}, func(t *testing.T, f storageRows) string {
		row := &models.ProviderPlatform{
			ProviderVersionID: f.providerVersion(t).ID, OS: "linux", Arch: "amd64", Filename: "provider.zip",
			Shasum: hex.EncodeToString(storageDigest[:]), BinaryPath: "providers/storage/1.0.0/provider.zip",
		}
		createVerifyRow(t, f.db, row, &row.ID)
		return row.BinaryPath
	}},
	{"cache entry", []string{"cache-entry"}, func(t *testing.T, f storageRows) string {
		row := &models.CacheEntry{
			ID: uuid.New(), OrganizationID: f.org.ID, Kind: "provider", SHA256: hex.EncodeToString(storageDigest[:]), LastUsedAt: time.Now(),
		}
		createVerifyRow(t, f.db, row, &row.ID)
		return row.ObjectKey()
	}},
}
