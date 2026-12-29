// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"context"
	"errors"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/repository"
	"gorm.io/gorm"
)

// onPlanOutputSealingWait is called at shutdown just before waiting for the worker. Only tests set it.
var onPlanOutputSealingWait func()

// startPlanOutputSealing seals the plan JSON of runs stored before encryption at rest (#933, AC73) on db.
// It runs beside the API, which reads both forms meanwhile, and stops when ctx ends; the next start seals
// what is left. The channel it returns closes when it has stopped and uses db no longer.
func startPlanOutputSealing(ctx context.Context, db *gorm.DB) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err := repository.NewRunRepository(db).SealPlanOutputs(ctx, 100)
		switch {
		case errors.Is(err, repository.ErrNoPlanOutputSealer), err != nil && ctx.Err() == nil:
			logger.Warnf("Sealing the plan output of earlier runs stopped after %d runs: %v", n, err)
		case err != nil:
			logger.Infof("Sealing the plan output of earlier runs stopped with the API after %d runs", n)
		case n > 0:
			logger.Infof("Sealed the plan output of %d earlier runs at rest", n)
		}
	}()
	return done
}
