// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// keyServer publishes signing keys and counts who asks for them.
type keyServer struct {
	t        *testing.T
	verifier *backchannelVerifier
	proxy    *AuthProxy
	fetches  atomic.Int32
	down     atomic.Bool
	hold     atomic.Pointer[chan struct{}]
	mu       sync.Mutex
	keys     jose.JSONWebKeySet
}

func newKeyServer(t *testing.T) *keyServer {
	t.Helper()
	s := &keyServer{t: t}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.fetches.Add(1)
		s.mu.Lock()
		keys := s.keys
		s.mu.Unlock()
		if hold := s.hold.Load(); hold != nil {
			<-*hold
		}
		if s.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(keys)
	}))
	t.Cleanup(upstream.Close)
	s.verifier = newBackchannelVerifier(upstream.URL, "", "test-client", http.DefaultClient, "https://zitadel.example.com")
	s.proxy = NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
	t.Cleanup(s.proxy.StopDecoyOrgIDsSweeper)
	s.proxy.backchannelVerifier = s.verifier
	return s
}

// key makes a signing key and, when published, puts it on the server. It returns what signs a notice with it.
func (s *keyServer) key(id string, publish bool) func(jti string) string {
	s.t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		s.t.Fatal(err)
	}
	if publish {
		s.mu.Lock()
		s.keys.Keys = append(s.keys.Keys[:len(s.keys.Keys):len(s.keys.Keys)], jose.JSONWebKey{Key: &priv.PublicKey, KeyID: id, Algorithm: string(jose.RS256), Use: "sig"})
		s.mu.Unlock()
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: priv, KeyID: id}}, (&jose.SignerOptions{}).WithType("logout+jwt"))
	if err != nil {
		s.t.Fatal(err)
	}
	return func(jti string) string {
		token, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": "https://zitadel.example.com", "aud": "test-client", "iat": time.Now().Unix(), "jti": jti, "sub": "user-1", "sid": "sess-1",
			"events": map[string]any{backchannelLogoutEvent: map[string]any{}},
		}).Serialize()
		if err != nil {
			s.t.Error(err)
		}
		return token
	}
}

func (s *keyServer) wantAnswer(named, token string, want int) {
	s.t.Helper()
	if w := postLogoutToken(s.proxy, token); w.Code != want {
		s.t.Errorf("%s: answered %d, want %d: %s", named, w.Code, want, w.Body.String())
	}
}

func (s *keyServer) wantFetches(named string, want int32) {
	s.t.Helper()
	if got := s.fetches.Load(); got != want {
		s.t.Errorf("%s: the keys were fetched %d times, want %d", named, got, want)
	}
}

// pass lets the wait after a forced refresh end.
func (s *keyServer) pass() {
	s.verifier.mu.Lock()
	defer s.verifier.mu.Unlock()
	s.verifier.refreshedAt = s.verifier.refreshedAt.Add(-keyRefreshWait)
}

func TestKeyRefresh_ManyUnknownKeysCauseOneRequest(t *testing.T) {
	s := newKeyServer(t)
	known, unknown := s.key("known", true), s.key("unknown", false)
	s.wantAnswer("the first notice", known("warm"), http.StatusOK)
	s.wantFetches("the first notice", 1)

	hold := make(chan struct{})
	s.hold.Store(&hold)
	token := unknown("burst")
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if w := postLogoutToken(s.proxy, token); w.Code != http.StatusBadRequest && w.Code != http.StatusServiceUnavailable {
				t.Errorf("answered %d", w.Code)
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	close(hold)
	wg.Wait()
	s.wantFetches("the burst", 2)
}

func TestKeyRefresh_WaitsBetweenRequests(t *testing.T) {
	s := newKeyServer(t)
	known, unknown := s.key("known", true), s.key("unknown", false)
	s.wantAnswer("the first notice", known("warm"), http.StatusOK)
	s.wantAnswer("an unknown key", unknown("a"), http.StatusBadRequest)
	s.wantFetches("an unknown key", 2)
	s.wantAnswer("a second one at once", unknown("b"), http.StatusServiceUnavailable)
	s.wantAnswer("a known key meanwhile", known("c"), http.StatusOK)
	s.wantFetches("during the wait", 2)
	s.pass()
	s.wantAnswer("after the wait", unknown("d"), http.StatusBadRequest)
	s.wantFetches("after the wait", 3)
}

// A key published during the wait is not lost: its notice is asked for again and then accepted.
func TestKeyRefresh_ANewKeyIsAcceptedAfterTheWait(t *testing.T) {
	s := newKeyServer(t)
	known, unknown := s.key("known", true), s.key("unknown", false)
	s.wantAnswer("the first notice", known("warm"), http.StatusOK)
	s.wantAnswer("an unknown key", unknown("a"), http.StatusBadRequest)
	token := s.key("new", true)("b")
	s.wantAnswer("the new key during the wait", token, http.StatusServiceUnavailable)
	s.pass()
	s.wantAnswer("its repeat", token, http.StatusOK)
}

// A notice checked against the keys of before is checked again against a list another request fetched
// meanwhile, without a request of its own.
func TestKeyRefresh_TriesAListFetchedMeanwhile(t *testing.T) {
	s := newKeyServer(t)
	known := s.key("known", true)
	s.wantAnswer("the first notice", known("warm"), http.StatusOK)
	tried, err := s.verifier.getKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token := s.key("new", true)("a")
	s.wantAnswer("the new key", token, http.StatusOK)
	s.wantFetches("the new key", 2)
	newer, asked, err := s.verifier.newerKeys(t.Context(), tried)
	if err != nil || asked || len(newer.keys) != 2 {
		t.Errorf("got %v, asked %v, %v; want the two keys fetched before", newer, asked, err)
	}
	s.wantFetches("the list fetched meanwhile", 2)
}

func TestKeyRefresh_AFailureKeepsTheKnownKeys(t *testing.T) {
	s := newKeyServer(t)
	known, unknown := s.key("known", true), s.key("unknown", false)
	s.wantAnswer("the first notice", known("warm"), http.StatusOK)
	s.down.Store(true)
	s.wantAnswer("an unknown key", unknown("a"), http.StatusServiceUnavailable)
	s.wantAnswer("a known key", known("b"), http.StatusOK)
	s.wantFetches("the failure", 2)
}

// An empty cache is filled whatever the wait says.
func TestKeyRefresh_AnEmptyCacheIsNotHeldBack(t *testing.T) {
	s := newKeyServer(t)
	known, unknown := s.key("known", true), s.key("unknown", false)
	s.down.Store(true)
	s.wantAnswer("no keys", known("a"), http.StatusServiceUnavailable)
	s.down.Store(false)
	s.wantAnswer("an unknown key", unknown("b"), http.StatusBadRequest)
	s.verifier.mu.Lock()
	s.verifier.keys = nil
	s.verifier.mu.Unlock()
	s.wantAnswer("a known key during the wait", known("c"), http.StatusOK)
}

// A caller that leaves while it fetches the keys does not fail the ones that wait for them.
func TestKeyRefresh_ACallerThatLeavesFailsNobody(t *testing.T) {
	s := newKeyServer(t)
	s.key("known", true)
	hold := make(chan struct{})
	s.hold.Store(&hold)
	ctx, leave := context.WithCancel(t.Context())
	errs := make(chan error, 2)
	go func() { _, err := s.verifier.getKeys(ctx); errs <- err }()
	for s.fetches.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	go func() { _, err := s.verifier.getKeys(t.Context()); errs <- err }()
	time.Sleep(50 * time.Millisecond)
	leave()
	time.Sleep(50 * time.Millisecond)
	close(hold)
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("a caller failed: %v", err)
		}
	}
	s.wantFetches("both callers", 1)
}

// domainUpstream answers the organization search once hold is closed.
func domainUpstream(t *testing.T, hold chan struct{}) (*AuthProxy, *atomic.Int32) {
	t.Helper()
	searches := &atomic.Int32{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/settings/login") {
			_, _ = w.Write([]byte(`{"settings":{"allowDomainDiscovery":true}}`))
			return
		}
		searches.Add(1)
		<-hold
		_, _ = w.Write([]byte(`{"result":[{"id":"7","name":"Acme","primaryDomain":"acme.example","state":"ORGANIZATION_STATE_ACTIVE"}]}`))
	}))
	t.Cleanup(upstream.Close)
	p := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
	t.Cleanup(p.StopDecoyOrgIDsSweeper)
	return p, searches
}

func lookUpDomain(ctx context.Context, p *AuthProxy, domain string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(ctx, http.MethodGet, "/auth/orgs/by-domain?domain="+domain, nil)
	p.LookupOrgByDomain(c) //nolint:contextcheck // the handler reads the context of the request in c
	return w
}

func TestLookupOrgByDomain_ManyFirstRequestsCauseOneSearch(t *testing.T) {
	hold := make(chan struct{})
	p, searches := domainUpstream(t, hold)
	var wg sync.WaitGroup
	for i := range 50 {
		domain := []string{"acme.example", "ACME.example", "%20Acme.Example"}[i%3]
		wg.Go(func() {
			if w := lookUpDomain(t.Context(), p, domain); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"id":"7"`) {
				t.Errorf("answered %d: %s", w.Code, w.Body.String())
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	close(hold)
	wg.Wait()
	if got := searches.Load(); got != 1 {
		t.Errorf("%d searches, want 1", got)
	}
}

func TestLookupOrgByDomain_ACallerThatLeavesFailsNobody(t *testing.T) {
	hold := make(chan struct{})
	p, searches := domainUpstream(t, hold)
	ctx, leave := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { lookUpDomain(ctx, p, "acme.example") })
	for searches.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	var other *httptest.ResponseRecorder
	wg.Go(func() { other = lookUpDomain(t.Context(), p, "acme.example") })
	time.Sleep(50 * time.Millisecond)
	leave()
	time.Sleep(50 * time.Millisecond)
	close(hold)
	wg.Wait()
	if other.Code != http.StatusOK || !strings.Contains(other.Body.String(), `"id":"7"`) {
		t.Errorf("the other caller got %d: %s", other.Code, other.Body.String())
	}
	if got := searches.Load(); got != 1 {
		t.Errorf("%d searches, want 1", got)
	}
}

// An answer of Zitadel that is an error reaches the caller as before and is not kept.
func TestLookupOrgByDomain_AnErrorIsPassedOnAndNotKept(t *testing.T) {
	var searches atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		searches.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"code":8}`))
	}))
	p := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
	defer p.StopDecoyOrgIDsSweeper()
	for range 2 {
		if w := lookUpDomain(t.Context(), p, "acme.example"); w.Code != http.StatusTooManyRequests || w.Body.String() != `{"code":8}` {
			t.Errorf("answered %d: %s", w.Code, w.Body.String())
		}
	}
	if got := searches.Load(); got != 2 {
		t.Errorf("%d searches, want 2", got)
	}
	upstream.Close()
	if w := lookUpDomain(t.Context(), p, "acme.example"); w.Code != http.StatusBadGateway {
		t.Errorf("without Zitadel: answered %d, want 502", w.Code)
	}
}

// A lookup that could not read the settings of an organization leaves it out and is not kept, so the
// next request finds it.
func TestLookupOrgByDomain_AnUnreadSettingIsNotKept(t *testing.T) {
	var broken atomic.Bool
	broken.Store(true)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !strings.HasPrefix(r.URL.Path, "/v2/settings/login"):
			_, _ = w.Write([]byte(`{"result":[{"id":"7","state":"ORGANIZATION_STATE_ACTIVE"},{"id":"8","state":"ORGANIZATION_STATE_ACTIVE"}]}`))
		case broken.Load() && r.URL.Query().Get("ctx.orgId") == "8":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = w.Write([]byte(`{"settings":{"allowDomainDiscovery":true}}`))
		}
	}))
	defer upstream.Close()
	p := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
	defer p.StopDecoyOrgIDsSweeper()
	for _, want := range []bool{false, true, true} {
		w := lookUpDomain(t.Context(), p, "acme.example")
		if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `"id":"7"`) || strings.Contains(body, `"id":"8"`) != want {
			t.Errorf("answered %d %s, want organization 8 listed = %t", w.Code, body, want)
		}
		broken.Store(false)
	}
}

// Whether the login name exists or not, the browser waits for the same number of calls to Zitadel.
func TestCreateSession_AsksZitadelAsOftenForEveryName(t *testing.T) {
	var calls atomic.Int32
	upstream := fakeUpstream(map[string]any{"ignoreUnknownUsernames": true}, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"session":{"factors":{"user":{"id":"789"}}}}`))
			return
		}
		var body strings.Builder
		_, _ = io.Copy(&body, r.Body)
		if !strings.Contains(body.String(), "known@example.com") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":5}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sessionId":"123","sessionToken":"token"}`))
	})
	defer upstream.Close()
	sessions := upstream.Config.Handler
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/settings/") {
			calls.Add(1)
		}
		sessions.ServeHTTP(w, r)
	})
	p := NewAuthProxy(AuthProxyConfig{ZitadelInternalURL: upstream.URL, PAT: "pat"})
	defer p.StopDecoyOrgIDsSweeper()
	asked := map[string]int32{}
	for _, name := range []string{"known@example.com", "ghost@example.com"} {
		calls.Store(0)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = newTestRequestWithBody(http.MethodPost, "/auth/sessions", `{"checks":{"user":{"loginName":"`+name+`"}}}`)
		p.CreateSession(c)
		if w.Code != http.StatusCreated {
			t.Fatalf("%s: answered %d: %s", name, w.Code, w.Body.String())
		}
		asked[name] = calls.Load()
	}
	if asked["known@example.com"] != 2 || asked["ghost@example.com"] != 2 {
		t.Errorf("calls to Zitadel: %v, want 2 for both", asked)
	}
}

// A new session whose id a made-up one in the cookie already has is a real session.
func TestStoreSession_ANewSessionReplacesAMadeUpOne(t *testing.T) {
	upstream := fakeUpstream(nil, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"session":{"factors":{"user":{"id":"789"}}}}`))
	})
	defer upstream.Close()
	p := cookieProxy(t, AuthProxyConfig{ZitadelInternalURL: upstream.URL})
	held := writtenCookie(t, p, sessionEntry{ID: "42", Token: "old", Decoy: true})
	for updated, want := range map[string]sessionEntry{
		"42": {ID: "42", Token: "new", Decoy: true},
		"":   {ID: "42", Token: "new", UserID: "789"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = newTestRequest(http.MethodPost, "/auth/sessions")
		c.Request.AddCookie(held)
		p.storeSessionFromResponse(c, updated, json.RawMessage(`{"sessionId":"42","sessionToken":"new"}`), nil)
		if got := entriesRead(p, signInCookie(t, w)); len(got) != 1 || got[0] != want {
			t.Errorf("update of %q: the cookie holds %+v, want %+v", updated, got, want)
		}
	}
}
