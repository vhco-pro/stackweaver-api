// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration && linux

package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/stretchr/testify/require"
)

// An operator runs the pass with kubectl exec in the API's own pod. There it shares the memory limit
// with the API, so even the largest object must take next to none of it.
func TestKeysReencryptMemoryWithTheLargestObject(t *testing.T) {
	const fixtureEnv = "SW_REENCRYPT_OBJECT_FIXTURE"
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if path := os.Getenv(fixtureEnv); path != "" {
		old, err := crypto.NewKeyring(oldKey)
		require.NoError(t, err)
		sealed, err := old.EncryptAtRest(make([]byte, runnercontract.MaxSnapshotBytes))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, sealed, 0o600))
		return
	}
	in := newKeysInstall(t, oldKey, true)
	both := [][]byte{newKey, oldKey}
	started, out := in.starts(t, both)
	require.True(t, started, out)
	promoteKey(t, in.db, newKey, 2*time.Hour)

	object := filepath.Join(t.TempDir(), "object")
	// Sealing the fixture takes several times its size, which this process must not keep.
	fixture := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$") //nolint:gosec // G204: re-executes this test binary
	fixture.Env = append(os.Environ(), fixtureEnv+"="+object)
	require.NoError(t, fixture.Run())
	key := "/fixture/" + models.ConfigurationCaptureKey("cv-large", "upload")
	small := map[string][]byte{} // the probe's object
	writes := 0
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag := fmt.Sprintf(`"%d"`, writes)
		stale := r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != etag
		content, exists := small[r.URL.Path]
		switch {
		case r.URL.Query().Get("list-type") == "2":
			listed := ""
			if strings.HasPrefix(key, "/fixture/"+r.URL.Query().Get("prefix")) {
				info, err := os.Stat(object)
				if err != nil {
					t.Error(err)
					return
				}
				listed = fmt.Sprintf("<Contents><Key>%s</Key><Size>%d</Size></Contents>", strings.TrimPrefix(key, "/fixture/"), info.Size())
			}
			_, _ = fmt.Fprintf(w, "<ListBucketResult><IsTruncated>false</IsTruncated>%s</ListBucketResult>", listed)
		case r.Method == http.MethodHead && r.URL.Path == "/fixture":
		case r.Method == http.MethodGet && r.URL.Path == key:
			w.Header().Set("ETag", etag)
			http.ServeFile(w, r, object)
		case r.Method == http.MethodGet && exists:
			w.Header().Set("ETag", etag)
			_, _ = w.Write(content)
		case r.Method == http.MethodPut && (stale || r.Header.Get("If-Match") != "" && !exists && r.URL.Path != key):
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
		case r.Method == http.MethodPut && r.URL.Path == key:
			next, err := os.Create(object + ".next") //nolint:gosec // G304: the test's own folder
			if err != nil {
				t.Error(err)
				return
			}
			_, copyErr := io.Copy(next, r.Body)
			require.NoError(t, copyErr)
			require.NoError(t, next.Close())
			require.NoError(t, os.Rename(object+".next", object))
			writes++
		case r.Method == http.MethodPut:
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			small[r.URL.Path] = body
			writes++
			w.Header().Set("ETag", fmt.Sprintf(`"%d"`, writes))
		case r.Method == http.MethodDelete:
			delete(small, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
		}
	}))
	defer store.Close()

	cmd := exec.CommandContext(t.Context(), in.bin, "keys", "reencrypt") //nolint:gosec // G204: runs the API this test built
	cmd.Dir = t.TempDir()
	cmd.Env = append(in.with(both), "STORAGE_ENDPOINT="+strings.TrimPrefix(store.URL, "http://"), "TMPDIR="+t.TempDir())
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	peak, err := peakMemory(cmd)
	require.NoError(t, err, output.String())
	require.Contains(t, output.String(), "Objects: 1 re-encrypted")
	t.Logf("the pass peaked at %d MiB with a %d MiB object", peak, runnercontract.MaxSnapshotBytes>>20)
	require.Positive(t, peak)
	require.Less(t, peak, 128)

	ring, err := crypto.NewKeyring(newKey)
	require.NoError(t, err)
	stored, err := os.Open(object) //nolint:gosec // G304: the test's own file
	require.NoError(t, err)
	defer func() { _ = stored.Close() }()
	require.NoError(t, ring.VerifyBinaryAtRest(stored, -1, runnercontract.MaxSnapshotBytes, false))
}

var highWaterMark = regexp.MustCompile(`VmHWM:\s+(\d+) kB`)

// peakMemory runs cmd and returns the most resident memory it had, in MiB. It reads the process's own
// high-water mark: the figure that wait reports includes this test's memory at the fork.
func peakMemory(cmd *exec.Cmd) (int, error) {
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	peak := 0
	for {
		select {
		case err := <-done:
			return peak / 1024, err
		case <-time.After(10 * time.Millisecond):
			status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
			if found := highWaterMark.FindSubmatch(status); found != nil {
				peak, _ = strconv.Atoi(string(found[1]))
			}
		}
	}
}
