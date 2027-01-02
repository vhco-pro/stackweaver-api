// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"context"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/apierror"
	"github.com/michielvha/stackweaver/backend/internal/api/v2/jsonapi"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/settings"
)

// inventoryQueue makes the requests of a handler that take an inventory's sync lock wait for each other,
// and for those of the other handlers, so that they hold one pooled connection between them (#1275). The
// caller has checked the permission, holds no connection and is in no other queue.
type inventoryQueue struct{ queue *keyqueue.Queue }

// SetInventoryQueue sets the queue, which every handler shares. Its timeout bounds the wait of a launch.
func (q *inventoryQueue) SetInventoryQueue(queue *keyqueue.Queue) { q.queue = queue }

// launchInTurn runs launch in the inventory's turn, also when the client has gone. When the turn does not
// come in time it answers 503, makes no job and returns false.
func (q *inventoryQueue) launchInTurn(c *gin.Context, inventoryID uuid.UUID, launch func()) bool {
	return q.launchInTurnWhile(context.WithoutCancel(c.Request.Context()), c, inventoryID, launch)
}

// launchInTurnWhile is launchInTurn that gives the place up when ctx ends.
func (q *inventoryQueue) launchInTurnWhile(ctx context.Context, c *gin.Context, inventoryID uuid.UUID, launch func()) bool {
	err := q.queue.DoInTime(ctx, inventoryID.String(), launch)
	if err != nil {
		apierror.QueueRefused(c, http.StatusServiceUnavailable, "earlier launches and edits of this inventory are still running; no job was created, try again")
	}
	return err == nil
}

// editInTurn runs edit in the inventory's turn. When the turn does not come within the bound of a hand
// write it answers 503, changes nothing and returns false.
func (q *inventoryQueue) editInTurn(c *gin.Context, inventoryID uuid.UUID, edit func()) bool {
	ctx, cancel := context.WithTimeout(c.Request.Context(), settings.HandWriteBound(os.Getenv))
	defer cancel()
	err := q.queue.Do(ctx, inventoryID.String(), edit)
	if err != nil {
		apierror.QueueRefused(c, http.StatusServiceUnavailable, "earlier launches and edits of this inventory are still running; nothing was saved, try again")
	}
	return err == nil
}

// handWriteInTurn is editInTurn for a hand write, which gets a context with what is left of its bound. It
// refuses as a hand write does that waited for the lock itself.
func (q *inventoryQueue) handWriteInTurn(c *gin.Context, inventoryID uuid.UUID, write func(ctx context.Context)) bool {
	ctx, cancel := context.WithTimeout(c.Request.Context(), settings.HandWriteBound(os.Getenv))
	defer cancel()
	err := q.queue.Do(ctx, inventoryID.String(), func() { write(ctx) })
	switch {
	case err == nil:
		return true
	case c.Request.Context().Err() != nil: // the client has gone
		c.Abort()
	default:
		jsonapi.WriteCodedError(c, http.StatusConflict, CodeInventoryBusy, jsonapi.TitleConflict, repository.ErrInventoryBusy.Error())
	}
	return false
}
