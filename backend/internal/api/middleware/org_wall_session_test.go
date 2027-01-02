// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package middleware

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// A browser session reaches the handlers under a named organization only as a member of it.
func TestOrgWall_SessionUnderANamedOrganization(t *testing.T) {
	user := uuid.New()
	for name, tc := range map[string]struct {
		route, path string
		resolver    *fakeResolver
		want        int
		lookups     int
	}{
		"member":                     {"/api/v2/organizations/:name/teams", "/api/v2/organizations/acme/teams", &fakeResolver{org: uuid.New(), member: true}, http.StatusOK, 1},
		"not a member":               {"/api/v2/organizations/:name/teams", "/api/v2/organizations/acme/teams", &fakeResolver{org: uuid.New()}, http.StatusNotFound, 1},
		"the organization itself":    {"/api/v2/organizations/:name", "/api/v2/organizations/acme", &fakeResolver{org: uuid.New()}, http.StatusNotFound, 1},
		"missing organization":       {"/api/v2/organizations/:name/teams", "/api/v2/organizations/acme/teams", &fakeResolver{err: gorm.ErrRecordNotFound}, http.StatusNotFound, 1},
		"organization lookup failed": {"/api/v2/organizations/:name/teams", "/api/v2/organizations/acme/teams", &fakeResolver{err: errors.New("down")}, http.StatusServiceUnavailable, 0},
		"membership lookup failed":   {"/api/v2/organizations/:name/teams", "/api/v2/organizations/acme/teams", &fakeResolver{org: uuid.New(), memberErr: errors.New("down")}, http.StatusServiceUnavailable, 1},
		"a route not yet classified": {"/api/v2/organizations/:name/unclassified", "/api/v2/organizations/acme/unclassified", &fakeResolver{org: uuid.New()}, http.StatusNotFound, 1},
		"platform route":             {"/api/v2/admin/organizations/:name", "/api/v2/admin/organizations/acme", &fakeResolver{}, http.StatusOK, 0},
		"list of organizations":      {"/api/v2/organizations", "/api/v2/organizations", &fakeResolver{}, http.StatusOK, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := runWall(t, wallTestCase{route: tc.route, reqPath: tc.path, userID: &user, resolver: tc.resolver})
			if got != tc.want || tc.resolver.callerLookups != tc.lookups {
				t.Errorf("status %d after %d membership lookups, want %d after %d", got, tc.resolver.callerLookups, tc.want, tc.lookups)
			}
		})
	}
}
