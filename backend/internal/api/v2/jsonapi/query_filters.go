// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package jsonapi

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// OptionalUUIDFilter returns nil for an empty filter and writes a 400 for a malformed UUID.
func OptionalUUIDFilter(c *gin.Context, name, value string) (*uuid.UUID, bool) {
	if value == "" {
		return nil, true
	}
	id, err := uuid.Parse(value)
	if err != nil {
		WriteError(c, http.StatusBadRequest, TitleBadRequest, name+" must be a UUID")
		return nil, false
	}
	return &id, true
}
