// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// decoySecretRefresh is how often a replica reads the stored decoy secret again, so that a reset
// reaches all of them. The login routes never read it themselves: only an unknown account would need
// it, and the extra query would show.
const decoySecretRefresh = 15 * time.Second

// watchDecoySecret returns the stored decoy secret and follows its resets until ctx ends.
func watchDecoySecret(ctx context.Context, db *gorm.DB, ring *crypto.Keyring) (func() []byte, error) {
	secret, err := repository.ReadDecoySecret(db.WithContext(ctx), ring)
	if err != nil {
		return nil, err
	}
	var current atomic.Pointer[[]byte]
	current.Store(&secret)
	go func() {
		tick := time.NewTicker(decoySecretRefresh)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				readCtx, cancel := context.WithTimeout(ctx, decoySecretRefresh/2)
				secret, err := repository.ReadDecoySecret(db.WithContext(readCtx), ring)
				cancel()
				if err != nil {
					if ctx.Err() == nil {
						logger.Warnf("Reading the decoy secret of the login pages again: %v", err)
					}
					continue
				}
				current.Store(&secret)
			}
		}
	}()
	return func() []byte { return *current.Load() }, nil
}
