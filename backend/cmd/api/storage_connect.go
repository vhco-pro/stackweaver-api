// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/storage"
)

const (
	storageAttemptTimeout = 25 * time.Second
	storageRetryFirst     = time.Second
	storageRetryMax       = 30 * time.Second
	// storageLifecycleTimeout bounds the bucket lifecycle report made on connecting.
	storageLifecycleTimeout = 5 * time.Second
)

var errStorageNotConnected = errors.New("object storage is not connected yet")

// reconnectingStorage is the client the API's routes hold from startup on. An object store that does
// not answer at start, as when a chart upgrade rolls it together with the API, is retried until it
// does, and every holder of this client reaches it from then on. Until then each call fails and
// /readyz reports the API unavailable. Once connected it stays connected: a later outage fails the
// calls made during it and leaves readiness alone, so it cannot take every replica out of service.
type reconnectingStorage struct {
	client atomic.Pointer[storage.Client]
}

// connectStorage makes one attempt before it returns, so a store that is up is connected when the
// routes are registered, and otherwise goes on retrying with backoff until ctx ends.
func connectStorage(ctx context.Context, cfg storage.Config) *reconnectingStorage {
	s := &reconnectingStorage{}
	err := s.attempt(ctx, cfg)
	if err == nil {
		return s
	}
	logger.Warnf("Failed to initialize storage: %v (retrying; the API is not ready until it succeeds)", err)
	go func() {
		delay := storageRetryFirst
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			err := s.attempt(ctx, cfg)
			if err == nil {
				logger.Info("Storage initialized")
				return
			}
			delay = min(2*delay, storageRetryMax)
			logger.Warnf("Failed to initialize storage: %v (retrying in %s)", err, delay)
		}
	}()
	return s
}

func (s *reconnectingStorage) attempt(ctx context.Context, cfg storage.Config) error {
	attempt, cancel := context.WithTimeout(ctx, storageAttemptTimeout)
	defer cancel()
	client, err := storage.NewClient(attempt, cfg)
	if err != nil {
		return err
	}
	lifecycle, cancelLifecycle := context.WithTimeout(ctx, storageLifecycleTimeout)
	defer cancelLifecycle()
	storage.CheckRecoveryLifecycle(lifecycle, client)
	s.client.Store(&client)
	return nil
}

// Connected reports whether the store has answered once. /readyz waits for it.
func (s *reconnectingStorage) Connected() bool { return s.client.Load() != nil }

func (s *reconnectingStorage) current() (storage.Client, error) {
	if c := s.client.Load(); c != nil {
		return *c, nil
	}
	return nil, errStorageNotConnected
}

func (s *reconnectingStorage) Put(ctx context.Context, key string, data []byte) error {
	c, err := s.current()
	if err != nil {
		return err
	}
	return c.Put(ctx, key, data)
}

// PutImmutable keeps the connected client's conditional create, which a wrapper would otherwise hide.
func (s *reconnectingStorage) PutImmutable(ctx context.Context, key string, data []byte) error {
	c, err := s.current()
	if err != nil {
		return err
	}
	return storage.PutImmutable(ctx, c, key, data)
}

func (s *reconnectingStorage) Get(ctx context.Context, key string) ([]byte, error) {
	c, err := s.current()
	if err != nil {
		return nil, err
	}
	return c.Get(ctx, key)
}

func (s *reconnectingStorage) Stat(ctx context.Context, key string) (storage.ObjectInfo, error) {
	c, err := s.current()
	if err != nil {
		return storage.ObjectInfo{}, err
	}
	return c.Stat(ctx, key)
}

func (s *reconnectingStorage) Delete(ctx context.Context, key string) error {
	c, err := s.current()
	if err != nil {
		return err
	}
	return c.Delete(ctx, key)
}

func (s *reconnectingStorage) PutStream(ctx context.Context, key string, reader io.Reader, size int64) error {
	c, err := s.current()
	if err != nil {
		return err
	}
	return c.PutStream(ctx, key, reader, size)
}

func (s *reconnectingStorage) GetStream(ctx context.Context, key string) (io.ReadCloser, error) {
	c, err := s.current()
	if err != nil {
		return nil, err
	}
	return c.GetStream(ctx, key)
}

func (s *reconnectingStorage) List(ctx context.Context, prefix string) ([]storage.ObjectInfo, error) {
	c, err := s.current()
	if err != nil {
		return nil, err
	}
	return c.List(ctx, prefix)
}

func (s *reconnectingStorage) ListPages(ctx context.Context, prefix string, visit func([]storage.ObjectInfo) error) error {
	c, err := s.current()
	if err != nil {
		return err
	}
	return c.ListPages(ctx, prefix, visit)
}

func (s *reconnectingStorage) PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error) {
	c, err := s.current()
	if err != nil {
		return "", err
	}
	return c.PresignGet(ctx, key, expiry)
}

func (s *reconnectingStorage) Ping(ctx context.Context) error {
	c, err := s.current()
	if err != nil {
		return err
	}
	return c.Ping(ctx)
}
