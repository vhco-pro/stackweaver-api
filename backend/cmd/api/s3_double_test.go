// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package main

import (
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/storage"
	"github.com/michielvha/stackweaver/core/storage/storagetest"
)

// s3Double serves store over the S3 protocol to a built binary and returns the environment that
// points the binary at it. With conditions false it accepts a conditional write and ignores its
// condition, as the bundled Garage does.
func s3Double(t *testing.T, store *storagetest.Memory, conditions bool) []string {
	t.Helper()
	const bucket = "fixture"
	type content struct {
		Key          string
		Size         int64
		LastModified string
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, named := strings.CutPrefix(r.URL.Path, "/"+bucket+"/")
		if !named || key == "" {
			if r.Method == http.MethodHead {
				return
			}
			objects, err := store.List(r.Context(), r.URL.Query().Get("prefix"))
			if err != nil {
				t.Error(err)
			}
			result := struct {
				XMLName     xml.Name `xml:"ListBucketResult"`
				IsTruncated bool
				Contents    []content
			}{}
			for _, object := range objects {
				result.Contents = append(result.Contents, content{object.Key, object.Size, object.LastModified.Format(time.RFC3339)})
			}
			_ = xml.NewEncoder(w).Encode(result)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			data, etag, err := store.GetWithETag(r.Context(), key)
			if errors.Is(err, storage.ErrNotFound) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
				return
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
		case http.MethodPut:
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if match := r.Header.Get("If-Match"); match != "" && conditions {
				err = store.PutIfMatch(r.Context(), key, data, match)
			} else {
				err = store.Put(r.Context(), key, data)
			}
			if errors.Is(err, storage.ErrObjectChanged) {
				w.WriteHeader(http.StatusPreconditionFailed)
				_, _ = io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
			}
		case http.MethodDelete:
			_ = store.Delete(r.Context(), key)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected storage request %s", r.Method)
		}
	}))
	t.Cleanup(server.Close)
	return []string{
		"STORAGE_ENDPOINT=" + strings.TrimPrefix(server.URL, "http://"), "STORAGE_USE_SSL=false", "STORAGE_FORCE_PATH_STYLE=true",
		"STORAGE_ACCESS_KEY=fixture", "STORAGE_SECRET_KEY=fixture", "STORAGE_BUCKET=" + bucket,
	}
}
