// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/repository"
)

// The API's shutdown with the identity sweep (#1128, D3 Shutdown, AC-14): the sweep's Stop runs
// concurrently with the other services and the HTTP drain, and the shutdown, including a failed drain
// that ends the process, returns only after Stop does.

// shutdownStore is a lease store whose acquisition and recording the test can hold.
type shutdownStore struct {
	mu           sync.Mutex
	held         bool
	acquireBlock bool // Acquire waits for its context
	acquiring    chan struct{}
	admitted     chan struct{} // closed when a recording starts
	releaseRec   chan struct{} // a recording waits for it
	recorded     atomic.Int64
	releases     atomic.Int64
	candidates   []repository.IdentityCandidate
}

func newShutdownStore() *shutdownStore {
	return &shutdownStore{acquiring: make(chan struct{}), admitted: make(chan struct{}), releaseRec: make(chan struct{})}
}

func (s *shutdownStore) Acquire(ctx context.Context) (uuid.UUID, bool, error) {
	s.mu.Lock()
	block := s.acquireBlock
	s.mu.Unlock()
	if block {
		close(s.acquiring)
		<-ctx.Done()
		return uuid.Nil, false, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held {
		return uuid.Nil, false, nil
	}
	s.held = true
	return uuid.New(), true, nil
}

func (s *shutdownStore) Renew(context.Context, uuid.UUID) (bool, error) { return true, nil }

func (s *shutdownStore) Release(context.Context, uuid.UUID) error {
	s.releases.Add(1)
	return nil
}

func (s *shutdownStore) RecordVerdict(context.Context, uuid.UUID, repository.IdentityVerdict) (bool, error) {
	select {
	case <-s.admitted:
	default:
		close(s.admitted)
	}
	<-s.releaseRec
	s.recorded.Add(1)
	return true, nil
}

func (s *shutdownStore) RecordUnanswered(context.Context, uuid.UUID, uuid.UUID) (time.Duration, error) {
	return 0, nil
}

func (s *shutdownStore) ForgetReturned(context.Context, uuid.UUID) error { return nil }

func (s *shutdownStore) Candidates(context.Context) ([]repository.IdentityCandidate, error) {
	return s.candidates, nil
}

// slowZitadel answers USER_STATE_INACTIVE for the first subject and holds every other read until its
// context ends.
type slowZitadel struct{ fast string }

func (z slowZitadel) CallZitadel(ctx context.Context, _, path string, _ any) (int, []byte, error) {
	if path == "/v2/users/"+z.fast {
		return http.StatusOK, []byte(`{"user":{"state":"USER_STATE_INACTIVE"}}`), nil
	}
	<-ctx.Done()
	return 0, nil, ctx.Err()
}

// TestShutdownWaitsForTheIdentitySweep: with one recording admitted and another candidate's read still
// in flight, a shutdown whose HTTP drain fails at once returns that error only after the admitted
// recording completed and the token was released; the unadmitted candidate records nothing.
func TestShutdownWaitsForTheIdentitySweep(t *testing.T) {
	store := newShutdownStore()
	store.candidates = []repository.IdentityCandidate{
		{UserID: uuid.New(), ZitadelSubject: "fast"},
		{UserID: uuid.New(), ZitadelSubject: "slow"},
	}
	sweep := auth.NewIdentitySweep(store, slowZitadel{fast: "fast"}, nil, time.Minute, 0)
	sweep.Start(t.Context())
	select {
	case <-store.admitted:
	case <-time.After(10 * time.Second):
		t.Fatal("no recording was admitted")
	}

	drainErr := errors.New("context deadline exceeded")
	var restRan atomic.Bool
	result := make(chan error, 1)
	go func() {
		result <- shutdownWithIdentity(sweep.Stop, func() error {
			restRan.Store(true)
			return drainErr
		})
	}()
	select {
	case err := <-result:
		t.Fatalf("shutdown returned %v while a recording was admitted", err)
	case <-time.After(200 * time.Millisecond):
	}
	if !restRan.Load() {
		t.Error("the other services and the drain did not run concurrently with the sweep's Stop")
	}
	close(store.releaseRec)
	select {
	case err := <-result:
		if !errors.Is(err, drainErr) {
			t.Errorf("shutdown returned %v, want the drain error", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("shutdown did not return within seven seconds of the recording completing")
	}
	if got := store.recorded.Load(); got != 1 {
		t.Errorf("recorded %d verdicts, want 1 (the unadmitted candidate records nothing)", got)
	}
	if got := store.releases.Load(); got != 1 {
		t.Errorf("released %d times, want 1", got)
	}
}

// TestShutdownDuringAnAcquisition: an acquisition in flight when the shutdown starts ends with the run
// context; nothing is released, and the shutdown returns at once.
func TestShutdownDuringAnAcquisition(t *testing.T) {
	store := newShutdownStore()
	store.acquireBlock = true
	sweep := auth.NewIdentitySweep(store, slowZitadel{}, nil, time.Minute, 0)
	sweep.Start(t.Context())
	select {
	case <-store.acquiring:
	case <-time.After(10 * time.Second):
		t.Fatal("no acquisition started")
	}
	start := time.Now()
	if err := shutdownWithIdentity(sweep.Stop, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("shutdown took %s with an acquisition in flight", took)
	}
	if got := store.releases.Load(); got != 0 {
		t.Errorf("released %d unconfirmed tokens", got)
	}
}

// TestShutdownWithoutASweep: without a Zitadel caller there is no sweep, and the shutdown runs the
// rest alone.
func TestShutdownWithoutASweep(t *testing.T) {
	want := errors.New("drain failed")
	if err := shutdownWithIdentity(nil, func() error { return want }); !errors.Is(err, want) {
		t.Errorf("got %v", err)
	}
}
