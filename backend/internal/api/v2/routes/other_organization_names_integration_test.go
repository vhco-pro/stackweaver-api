// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Gated behind `integration`; skips unless $TEST_DATABASE_URL is set. Everything it writes goes to the
// golden harness's throwaway database.

//go:build integration
// +build integration

package routes_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
)

// A signed-in user who does not belong to an organization gets, on every route under its name, the answer
// for a name that does not exist: the same status, headers and body, whatever the request body. So does a
// platform administrator, and someone whose membership ended while their session went on. A member without
// any permission is still told that they lack it.
func TestOrganizationOfOthersIsAnsweredAsMissing(t *testing.T) {
	h := setupGoldenHarness(t)
	sfx := uuid.NewString()[:8]
	newUser := func(name string) *models.User {
		u := &models.User{ID: uuid.New(), ZitadelSubject: name + "-" + sfx, Email: name + "-" + sfx + "@test.local"}
		if err := h.db.Create(u).Error; err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		return u
	}
	session := func(u *models.User) string {
		raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(h.db), auth.DefaultSessionLimits, time.Now).
			Start(&models.BrowserSession{UserID: u.ID, ZitadelSubject: u.ZitadelSubject, ZitadelSID: "sid-" + u.ID.String(), Email: u.Email})
		if err != nil {
			t.Fatalf("start a browser session: %v", err)
		}
		return raw
	}
	outsider, admin, plain := newUser("outsider"), newUser("admin"), newUser("plain")
	org := &models.Organization{ID: uuid.New(), Name: "zz-theirs-" + sfx}
	deleted := &models.Organization{ID: uuid.New(), Name: "zz-deleted-" + sfx}
	membership := &models.OrganizationMember{ID: uuid.New(), OrganizationID: org.ID, UserID: plain.ID}
	for _, row := range []any{
		org, deleted, membership,
		&models.OrganizationMember{ID: uuid.New(), OrganizationID: deleted.ID, UserID: outsider.ID},
	} {
		if err := h.db.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	if err := h.db.Model(deleted).Update("deleted_at", time.Now()).Error; err != nil {
		t.Fatalf("delete an organization: %v", err)
	}
	if err := h.db.Model(admin).Update("platform_admin", true).Error; err != nil {
		t.Fatalf("make a platform administrator: %v", err)
	}
	missing := "zz-absent-" + sfx

	send := func(raw, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
		browserHeaders(req)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec
	}
	const prefix = "/api/v2/organizations/:name"
	// at is the path of a route with name in place of the organization, the segment after "organizations".
	at := func(route, name string) string {
		segments := strings.Split(h.buildPath(route), "/")
		segments[4] = name
		return strings.Join(segments, "/")
	}
	compared := 0
	same := func(raw, who, name string) {
		for _, rt := range h.router.Routes() {
			if rt.Path != prefix && !strings.HasPrefix(rt.Path, prefix+"/") {
				continue
			}
			compared++
			for _, body := range []string{`{}`, `{`} {
				theirs := send(raw, rt.Method, at(rt.Path, name), body)
				absent := send(raw, rt.Method, at(rt.Path, missing), body)
				// The router's own 404, for a path that matches no route, has another body.
				if theirs.Code != http.StatusNotFound || !strings.Contains(theirs.Body.String(), `"detail":"Organization not found"`) || theirs.Code != absent.Code || theirs.Body.String() != absent.Body.String() ||
					theirs.Header().Get("Content-Type") != absent.Header().Get("Content-Type") {
					t.Errorf("%s on %s %s (body %s):\n  theirs:  %d %.200s\n  missing: %d %.200s", who, rt.Method, rt.Path, body, theirs.Code, theirs.Body, absent.Code, absent.Body)
				}
			}
		}
	}
	same(session(outsider), "a user outside", org.Name)
	if compared < 50 {
		t.Fatalf("only %d routes compared", compared)
	}
	same(session(admin), "a platform administrator", org.Name)
	same(session(outsider), "a member of a deleted organization", deleted.Name)

	raw, path := session(plain), "/api/v2/organizations/"+org.Name
	if rec := send(raw, http.MethodGet, path, ""); rec.Code != http.StatusOK {
		t.Errorf("a member reads the organization: %d %.200s, want 200", rec.Code, rec.Body)
	}
	if rec := send(raw, http.MethodPatch, path, `{}`); rec.Code != http.StatusForbidden {
		t.Errorf("a member without permission updates the organization: %d %.200s, want 403", rec.Code, rec.Body)
	}
	if err := h.db.Delete(membership).Error; err != nil {
		t.Fatalf("end the membership: %v", err)
	}
	same(raw, "a former member", org.Name)
}

// The signing key routes name the organization as a namespace, in the path or in the body, and answer
// someone who does not belong to it as they answer a namespace that does not exist.
func TestSigningKeysOfOthersAreAnsweredAsMissing(t *testing.T) {
	h := setupGoldenHarness(t)
	sfx := uuid.NewString()[:8]
	user := &models.User{ID: uuid.New(), ZitadelSubject: "keys-" + sfx, Email: "keys-" + sfx + "@test.local"}
	org := &models.Organization{ID: uuid.New(), Name: "zz-keys-" + sfx}
	if err := errors.Join(h.db.Create(user).Error, h.db.Create(org).Error); err != nil {
		t.Fatalf("seed: %v", err)
	}
	key := &models.GPGKey{OrganizationID: org.ID, KeyID: "ABCD" + strings.ToUpper(sfx), ASCIIArmor: "armor", CreatedBy: user.ID}
	if err := h.db.Create(key).Error; err != nil {
		t.Fatalf("seed the key: %v", err)
	}
	raw, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(h.db), auth.DefaultSessionLimits, time.Now).
		Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "sid-" + sfx, Email: user.Email})
	if err != nil {
		t.Fatalf("start a browser session: %v", err)
	}
	const base = "/api/registry/private/v2/gpg-keys"
	send := func(method, path, namespace, keyID string) (int, string) {
		body := `{"data":{"type":"gpg-keys","attributes":{"namespace":"` + namespace + `","ascii-armor":"x"}}}`
		if path == "" {
			path = "/" + namespace + "/" + keyID
		}
		req := httptest.NewRequestWithContext(t.Context(), method, strings.TrimSuffix(base+path, "/"), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/vnd.api+json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: raw})
		browserHeaders(req)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	for _, tc := range []struct{ method, path, keyID string }{
		{http.MethodPost, "/", ""},
		{http.MethodGet, "", key.KeyID},
		{http.MethodGet, "", "FFFF"},
		{http.MethodPatch, "", key.KeyID},
		{http.MethodPatch, "", "FFFF"},
		{http.MethodDelete, "", key.KeyID},
		{http.MethodDelete, "", "FFFF"},
	} {
		code, body := send(tc.method, tc.path, org.Name, tc.keyID)
		wantCode, want := send(tc.method, tc.path, "zz-absent-"+sfx, tc.keyID)
		if code != http.StatusNotFound || code != wantCode || body != want || !strings.Contains(body, "Organization not found") {
			t.Errorf("%s key %q: theirs %d %s, missing %d %s", tc.method, tc.keyID, code, body, wantCode, want)
		}
	}
}
