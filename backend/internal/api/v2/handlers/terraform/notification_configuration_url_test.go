// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/michielvha/stackweaver/core/models"
)

// An edit is judged by what would be stored: only email does without a URL.
func TestValidateNotificationURL(t *testing.T) {
	for _, tc := range []struct {
		destination models.NotificationDestinationType
		url         string
		want        bool
	}{
		{models.NotificationDestinationGeneric, "https://example.com/hook", true},
		{models.NotificationDestinationGeneric, "", false},
		{models.NotificationDestinationSlack, "", false},
		{models.NotificationDestinationMicrosoftTeams, "", false},
		{models.NotificationDestinationEmail, "", true},
	} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		got := validateNotificationURL(c, &models.NotificationConfiguration{Destination: tc.destination, URL: tc.url})
		if got != tc.want || (!got && rec.Code != http.StatusUnprocessableEntity) {
			t.Errorf("%s with URL %q = %t with HTTP %d, want %t", tc.destination, tc.url, got, rec.Code, tc.want)
		}
	}
}
