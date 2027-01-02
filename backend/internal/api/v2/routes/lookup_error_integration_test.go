// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/google/uuid"
	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/backend/internal/services/apikey"
	"github.com/michielvha/stackweaver/backend/internal/services/auth"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/repository"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// The registry downloads must reach the publication lookup even when the response has no body.
var registryReadBaselines = map[string]int{
	"/v1/providers/:namespace/:name":                                 http.StatusOK,
	"/v1/providers/:namespace/:name/:version":                        http.StatusOK,
	"/v1/providers/:namespace/:name/versions":                        http.StatusOK,
	"/v1/modules/:namespace/:name/:provider":                         http.StatusOK,
	"/v1/modules/:namespace/:name/:provider/:version":                http.StatusOK,
	"/v1/modules/:namespace/:name/:provider/versions":                http.StatusOK,
	"/v1/modules/:namespace/:name/:provider/download":                http.StatusNoContent,
	"/v1/modules/:namespace/:name/:provider/:version/download":       http.StatusNoContent,
	"/v1/modules/:namespace/:name/:provider/:version/archive.tar.gz": http.StatusOK,
	"/v1/providers/:namespace/:name/download/:os/:arch":              http.StatusOK,
	"/v1/providers/:namespace/:name/:version/download/:os/:arch":     http.StatusOK,
	"/v1/providers/:namespace/:name/:version/binary/:os/:arch":       http.StatusOK,
	"/v1/providers/:namespace/:name/:version/sha256sums":             http.StatusOK,
	"/v1/providers/:namespace/:name/:version/sha256sums.sig":         http.StatusOK,
	"/v2/modules/:namespace/:name/:provider/downloads/summary":       http.StatusOK,
	"/v2/providers/:namespace/:name/downloads/summary":               http.StatusOK,
}

// These reads have separate permission and document-building queries. Match
// their resource lookup by repository method, including its preloads.
var scopedResourceQueries = map[string][]string{
	"/api/v2/workspaces/:id":                                 {".(*WorkspaceRepository).GetByID"},
	"/api/v2/organizations/:name/workspaces/:workspace_name": {".(*WorkspaceRepository).GetByOrganizationAndName"},
	"/api/v2/organizations/:name/teams/:teamName":            {".(*TeamRepository).GetVisibleByName"},
	"/api/v2/teams/:id":                                      {".(*TeamRepository).TeamOrganizationID", ".(*TeamRepository).GetVisibleByID"},
	"/api/v2/vcs-connections/:id":                            {".(*VCSConnectionRepository).GetInOrganizationWithHealth", ".(*VCSConnectionRepository).GetReadableWithHealth"},
	"/api/v2/organizations/:name/varsets/:id":                {".(*VariableSetRepository).GetInOrganization"},
}

var errInjectedLookup = errors.New("injected lookup failure at database.invalid")

// useLowCostToken keeps the real token verifier and gives the key owned by this test database a low-cost
// hash, since the test verifies the same token on every request.
func useLowCostToken(t *testing.T, h *goldenHarness) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(h.token), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.db.Model(&models.APIKey{}).Where("user_id = ? AND key_prefix = ?", h.userID, apikey.GetKeyPrefix(h.token)).
		UpdateColumn("key_hash", string(hash)).Error; err != nil {
		t.Fatal(err)
	}
}

func startLookupSession(t *testing.T, h *goldenHarness, user *models.User) string {
	t.Helper()
	session, _, err := auth.NewSessions(repository.NewBrowserSessionRepository(h.db), auth.DefaultSessionLimits, time.Now).
		Start(&models.BrowserSession{UserID: user.ID, ZitadelSubject: user.ZitadelSubject, ZitadelSID: "lookup-" + user.ID.String(), Email: user.Email})
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// injectReadFailures makes the queries that the stored trial selects fail while a request runs.
func injectReadFailures(t *testing.T, db *gorm.DB) *atomic.Pointer[readFailure] {
	t.Helper()
	active := &atomic.Pointer[readFailure]{}
	fail := func(tx *gorm.DB) {
		trial := active.Load()
		// GORM runs callbacks while building subqueries, without executing SQL.
		if trial == nil || tx.DryRun {
			return
		}
		site := readQuerySite(tx)
		if !site.inRequest {
			return
		}
		n := trial.queries.Add(1)
		if n == trial.failAt || trial.failTable != "" && trial.failTable == tx.Statement.Table ||
			trial.failUserPreload && tx.Statement.Table == "users" && tx.Statement.ReflectValue.Kind() == reflect.Slice {
			trial.query.Store(site)
			_ = tx.AddError(errInjectedLookup)
		}
	}
	query, rows := db.Callback().Query(), db.Callback().Row()
	if err := query.Before("gorm:query").Register(t.Name(), fail); err != nil {
		t.Fatal(err)
	}
	if err := rows.Before("gorm:row").Register(t.Name(), fail); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := query.Remove(t.Name()); err != nil {
			t.Error(err)
		}
		if err := rows.Remove(t.Name()); err != nil {
			t.Error(err)
		}
	})
	return active
}

// A record of another organization answers as one that does not exist, whichever query of the request
// fails: a failed association read must not say that the record is there.
func TestForeignRecordIsAbsentWhenAQueryFails(t *testing.T) {
	h := setupGoldenHarness(t)
	suffix := uuid.NewString()[:8]
	create := func(row any) {
		t.Helper()
		if err := h.db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	user := models.User{ID: uuid.New(), Email: "outsider-" + suffix + "@example.test", Name: "Outsider", ZitadelSubject: "outsider-" + suffix}
	create(&user)
	own := models.Organization{ID: uuid.New(), Name: "outsider-" + suffix}
	create(&own)
	create(&models.OrganizationMember{ID: uuid.New(), OrganizationID: own.ID, UserID: user.ID})
	owners := models.Team{ID: uuid.New(), OrganizationID: own.ID, Name: "owners"}
	create(&owners)
	create(&models.TeamMember{ID: uuid.New(), TeamID: owners.ID, UserID: user.ID})
	project := models.Project{ID: uuid.New(), OrganizationID: own.ID, Name: "own"}
	create(&project)
	workspace := models.Workspace{ProjectID: project.ID, Name: "own"}
	create(&workspace)
	ownChannel := models.AnsibleNotificationTemplate{OrganizationID: own.ID, Name: "own", Type: models.NotificationTypeWebhook}
	create(&ownChannel)

	var foreign models.Workspace
	if err := h.db.Preload("Project").Take(&foreign, "id <> ?", workspace.ID).Error; err != nil {
		t.Fatal(err)
	}
	orgID := foreign.Project.OrganizationID
	var template models.AnsibleJobTemplate
	var varset models.VariableSet
	if err := h.db.Take(&template).Error; err != nil {
		t.Fatal(err)
	}
	if err := h.db.Take(&varset).Error; err != nil {
		t.Fatal(err)
	}
	secret := models.Team{ID: uuid.New(), OrganizationID: orgID, Name: "secret-" + suffix, Visibility: "secret"}
	create(&secret)
	channel := models.AnsibleNotificationTemplate{OrganizationID: orgID, Name: "foreign-" + suffix, Type: models.NotificationTypeWebhook}
	create(&channel)
	attachment := models.AnsibleNotificationAttachment{NotificationTemplateID: channel.ID, JobTemplateID: &template.ID}
	create(&attachment)
	runTask := models.RunTask{OrganizationID: orgID, Name: "foreign-" + suffix, URL: "https://tasks.example.test"}
	create(&runTask)
	attached := models.WorkspaceTask{WorkspaceID: foreign.ID, TaskID: runTask.ID, EnforcementLevel: "advisory"}
	create(&attached)

	session := startLookupSession(t, h, &user)
	active := injectReadFailures(t, h.db)
	none := uuid.NewString()
	teamUpdate := `{"data":{"type":"teams","attributes":{"name":"renamed"}}}`
	bulk := `{"data":{"type":"bulk_actions","attributes":{"action_type":"change_requests","action_inputs":{"subject":"s","message":"m"},"target_ids":["%s"]}}}`
	attach := `{"data":{"type":"ansible-notification-attachments","attributes":{"on-failure":true},"relationships":{"notification-template":{"data":{"type":"ansible-notification-templates","id":"%s"}},"job-template":{"data":{"type":"ansible-job-templates","id":"%s"}}}}}`
	for _, tc := range []struct {
		name, method, path, body string
		foreign, missing         string // what the record's place in the path or the body holds
	}{
		{"workspace", http.MethodGet, "/workspaces/%s", "", foreign.ID, "ws-" + none[:16]},
		{"project", http.MethodGet, "/projects/%s", "", foreign.ProjectID.String(), none},
		{"job template", http.MethodGet, "/ansible/job-templates/%s", "", template.ID.String(), none},
		{"variable set", http.MethodGet, "/varsets/%s", "", varset.ID, "varset-" + none[:16]},
		{"variable set of the own organization", http.MethodGet, "/organizations/" + own.Name + "/varsets/%s", "", varset.ID, "varset-" + none[:16]},
		{"team", http.MethodGet, "/teams/%s", "", secret.ID.String(), none},
		{"team update", http.MethodPatch, "/teams/%s", teamUpdate, secret.ID.String(), none},
		{"team delete", http.MethodDelete, "/teams/%s", "", secret.ID.String(), none},
		{"team token", http.MethodGet, "/teams/%s/authentication-token", "", secret.ID.String(), none},
		{"notification detach", http.MethodDelete, "/organizations/" + own.Name + "/ansible/notification-attachments/%s", "", attachment.ID.String(), none},
		{"notification attach", http.MethodPost, "/organizations/" + own.Name + "/ansible/notification-attachments", fmt.Sprintf(attach, ownChannel.ID, "%s"), template.ID.String(), none},
		{"workspace run task", http.MethodGet, "/workspaces/" + workspace.ID + "/tasks/%s", "", attached.ID, "wstask-" + none[:16]},
		{"run task of a foreign workspace", http.MethodGet, "/workspaces/%s/tasks/" + attached.ID, "", foreign.ID, "ws-" + none[:16]},
		{"change request", http.MethodPost, "/organizations/" + own.Name + "/explorer/bulk-actions", bulk, foreign.ID, "ws-" + none[:16]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// An answer may repeat the identifier that was asked for.
			send := func(id string, failAt int64) (string, *readFailure) {
				target, body := tc.path, tc.body
				if strings.Contains(target, "%s") {
					target = fmt.Sprintf(target, id)
				} else {
					body = fmt.Sprintf(body, id)
				}
				req := httptest.NewRequest(tc.method, "/api/v2"+target, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/vnd.api+json")
				req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session})
				browserHeaders(req)
				trial := &readFailure{failAt: failAt}
				active.Store(trial)
				defer active.Store(nil)
				status, answer := captureGoldenHTTP(t, h.router, req)
				return fmt.Sprintf("HTTP %d %s", status, strings.ReplaceAll(string(answer), id, "ID")), trial
			}
			absent, absentReads := send(tc.missing, 0)
			hidden, reads := send(tc.foreign, 0)
			if hidden != absent || !strings.HasPrefix(absent, "HTTP 404 ") {
				t.Fatalf("foreign: %s, missing: %s, want the same 404", hidden, absent)
			}
			for n := int64(1); n <= reads.queries.Load(); n++ {
				want := absent
				if n <= absentReads.queries.Load() {
					want, _ = send(tc.missing, n)
				}
				got, trial := send(tc.foreign, n)
				failed := trial.query.Load()
				if failed == nil {
					t.Fatalf("query %d was not injected", n)
				}
				// A failed sign-in or permission query has its own answer, outside the lookup of the record.
				if got != want && failed.resource {
					t.Errorf("query %d (%s %s) fails: foreign: %s, missing: %s", n, failed.table, failed.repository, got, want)
				}
			}
		})
	}
}

func TestReadQueryFailureIsNotAbsence(t *testing.T) {
	objects, store := runPermissionsObjectStore(t)
	if redisDB := os.Getenv("TEST_REDIS_DB"); redisDB != "" {
		t.Setenv("REDIS_DB", redisDB)
	}
	h := setupGoldenHarness(t, v2routes.WithStorage(store))
	seedGoldenRunLogs(t, h)
	seedRegistryReadTargets(t, h, objects)
	seedConfigurationArchive(t, h, objects)
	seedAnsibleConfigs(t, h)
	useLowCostToken(t, h)
	var user models.User
	if err := h.db.First(&user, "id = ?", h.userID).Error; err != nil {
		t.Fatal(err)
	}
	session := startLookupSession(t, h, &user)
	active := injectReadFailures(t, h.db)

	// The browser's delete path also reads the key before it can delete it.
	t.Run("delete API key", func(t *testing.T) {
		send := func(id uuid.UUID) (int, []byte) {
			target := "/api/v2/settings/api-keys/" + id.String()
			req := httptest.NewRequest(http.MethodDelete, target, http.NoBody)
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session})
			browserHeaders(req)
			return captureGoldenHTTP(t, h.router, req)
		}
		missing := uuid.New()
		missingStatus, missingBody := send(missing)
		if status, body := missingStatus, missingBody; status != http.StatusNotFound {
			t.Fatalf("missing key: HTTP %d %s, want 404", status, body)
		}
		var outsider models.User
		if err := h.db.First(&outsider, "id <> ?", h.userID).Error; err != nil {
			t.Fatal(err)
		}
		foreign := models.APIKey{UserID: &outsider.ID, Name: "foreign lookup fixture", KeyPrefix: "lookup-foreign", KeyHash: "fixture-foreign-hash"}
		owned := models.APIKey{UserID: &h.userID, Name: "owned lookup fixture", KeyPrefix: "lookup-owner", KeyHash: "fixture-lookup-hash"}
		for _, key := range []*models.APIKey{&foreign, &owned} {
			if err := h.db.Create(key).Error; err != nil {
				t.Fatal(err)
			}
		}
		active.Store(&readFailure{failUserPreload: true})
		if status, body := send(foreign.ID); status != missingStatus || !bytes.Equal(body, missingBody) {
			t.Errorf("foreign key: HTTP %d %s, absent: HTTP %d %s", status, body, missingStatus, missingBody)
		}
		if status, body := send(owned.ID); status != http.StatusNoContent {
			t.Errorf("owned key: HTTP %d %s, want 204", status, body)
		}
		active.Store(nil)
		for _, key := range []*models.APIKey{&foreign, &owned} {
			var count int64
			if err := h.db.Model(key).Where("id = ?", key.ID).Count(&count).Error; err != nil {
				t.Fatal(err)
			}
			if (count == 1) != (key == &foreign) {
				t.Errorf("key %s: %d rows after delete", key.Name, count)
			}
		}
		trial := &readFailure{failTable: "api_keys"}
		active.Store(trial)
		defer active.Store(nil)
		if status, body := send(missing); trial.query.Load() == nil || status != http.StatusServiceUnavailable || bytes.Contains(body, []byte(errInjectedLookup.Error())) {
			t.Fatalf("unavailable key lookup: HTTP %d %s, want 503 without the database error", status, body)
		}
	})

	for name, link := range signedDownloads(t, h) {
		t.Run("signed link/"+name, func(t *testing.T) {
			address, err := url.Parse(link)
			if err != nil || address.Query().Get("token") == "" {
				t.Fatalf("link %q carries no token: %v", link, err)
			}
			send := func(failAt int64) (int, []byte, *readFailure) {
				trial := &readFailure{failAt: failAt}
				active.Store(trial)
				defer active.Store(nil)
				status, body := captureGoldenHTTP(t, h.router, httptest.NewRequest(http.MethodGet, address.RequestURI(), http.NoBody))
				return status, body, trial
			}
			status, body, baseline := send(0)
			if status != http.StatusOK || baseline.queries.Load() == 0 {
				t.Fatalf("link alone: HTTP %d %s after %d queries, want 200", status, body, baseline.queries.Load())
			}
			for n := int64(1); n <= baseline.queries.Load(); n++ {
				if got, body, trial := send(n); got != http.StatusServiceUnavailable {
					t.Errorf("query %d (%s): HTTP %d %s, want 503", n, trial.query.Load().table, got, body)
				}
			}
		})
	}

	// A failed lookup of one of these resources is a 503 on every route that makes it.
	resourceLookups := map[string]int{}
	for _, resource := range []string{
		"AnsibleCredential", "AnsibleInventory", "AnsibleJob", "AnsibleJobTemplate", "AnsiblePlaybook", "AnsibleSchedule",
		"AnsibleWorkflow", "ChangeRequest", "ConfigurationVersion", "NotificationConfiguration", "Run", "RunTask",
	} {
		resourceLookups[".(*"+resource+"Repository).GetByID"] = 0
	}
	reads, failures := map[string]int{}, map[string]int{}
	registryRoutes := maps.Clone(registryReadBaselines)
	concealed := 0
	for _, route := range h.router.Routes() {
		registryProtocol := strings.HasPrefix(route.Path, "/v1/") || strings.HasPrefix(route.Path, "/v2/")
		if route.Method != http.MethodGet || !registryProtocol &&
			!strings.HasPrefix(route.Path, "/api/v2/") && !strings.HasPrefix(route.Path, "/api/registry/") {
			continue
		}
		key := route.Method + " " + route.Path
		if _, excluded := goldenExclusions[key]; excluded {
			continue
		}
		if _, proxied := goldenOIDCEndpoints[key]; proxied {
			continue
		}
		expected := readFailureBaseline(t, route.Path)
		delete(registryRoutes, route.Path)
		for _, identity := range []string{"session", "token"} {
			if registryProtocol && identity == "session" {
				continue // The registry protocol authenticates with bearer tokens.
			}
			want := expected
			if identity == "session" && route.Path == "/api/v2/settings/api-keys" {
				want = http.StatusOK
			}
			if want < 200 || want >= 300 {
				continue // The recording exercises a refusal or an absent resource.
			}
			target := h.goldenTarget(t, route.Path, goldenParamOverrides[key], goldenQueries[key])
			t.Run(key+"/"+identity, func(t *testing.T) {
				registryLookup := registryReadBaselines[route.Path] != 0
				resourceQueries := scopedResourceQueries[route.Path]
				requireLookup := registryLookup || len(resourceQueries) > 0
				send := func(failAt int64) (int, []byte, *readFailure) {
					req := httptest.NewRequest(http.MethodGet, target, http.NoBody)
					if identity == "session" {
						req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session})
						browserHeaders(req)
					} else {
						req.Header.Set("Authorization", "Bearer "+h.token)
					}
					trial := &readFailure{failAt: failAt}
					active.Store(trial)
					defer active.Store(nil)
					status, body := captureGoldenHTTP(t, h.router, req)
					return status, body, trial
				}
				status, body, baseline := send(0)
				if status != want {
					t.Fatalf("seeded read: HTTP %d %s, want %d", status, body, want)
				}
				if baseline.queries.Load() == 0 {
					if requireLookup {
						t.Fatal("baseline did not reach a resource lookup")
					}
					return
				}
				reads[identity]++
				lookups := 0
				for n := int64(1); n <= baseline.queries.Load(); n++ {
					got, body, trial := send(n)
					if trial.queries.Load() < n {
						t.Fatalf("read ended before query %d: HTTP %d after %d queries", n, got, trial.queries.Load())
					}
					failures[identity]++
					failed := trial.query.Load()
					if failed == nil {
						t.Fatalf("query %d was not injected", n)
					}
					if got == http.StatusNotFound && failed.visibility {
						concealed++
					}
					if got == http.StatusNotFound && !failed.visibility || bytes.Contains(body, []byte(errInjectedLookup.Error())) ||
						got == http.StatusInternalServerError && len(body) == 0 {
						t.Errorf("query %d (%s): HTTP %d %s, want no 404, panic or database error", n, failed.table, got, body)
					}
					_, resourceLookup := resourceLookups[failed.repository]
					if resourceLookup && failed.resource {
						resourceLookups[failed.repository]++
						if got != http.StatusServiceUnavailable {
							t.Errorf("resource lookup %d (%s): HTTP %d %s, want 503", n, failed.repository, got, body)
						}
					}
					if failed.resource && (registryLookup || slices.Contains(resourceQueries, failed.repository)) {
						lookups++
						if got != http.StatusServiceUnavailable {
							t.Errorf("resource lookup %d (%s): HTTP %d %s, want 503", n, failed.table, got, body)
						}
					}
				}
				if requireLookup && lookups == 0 {
					t.Error("no resource lookup was exercised")
				}
			})
		}
	}
	t.Logf("%d visibility checks kept their concealed response", concealed)
	for _, identity := range []string{"session", "token"} {
		t.Logf("%s: %d reads, %d failed queries", identity, reads[identity], failures[identity])
	}
	t.Run("coverage", func(t *testing.T) {
		for route := range registryRoutes {
			t.Errorf("missing seeded registry route %s", route)
		}
		for lookup, failed := range resourceLookups {
			if failed == 0 {
				t.Errorf("no read exercised %s", lookup)
			}
		}
		for _, identity := range []string{"session", "token"} {
			if reads[identity] < 100 {
				t.Errorf("%s reached only %d database-backed reads", identity, reads[identity])
			}
		}
	})
}

// readFailureBaseline selects successful recordings before issuing any requests.
func readFailureBaseline(t *testing.T, path string) int {
	t.Helper()
	if status := registryReadBaselines[path]; status != 0 {
		return status
	}
	if path == configurationDownload {
		return http.StatusOK // The recording has no archive. This test seeds one.
	}
	raw, err := os.ReadFile(filepath.Join(goldenDir, fixtureName(http.MethodGet, path)))
	if err != nil {
		t.Fatal(err)
	}
	var recorded goldenFixture
	if err := json.Unmarshal(raw, &recorded); err != nil {
		t.Fatal(err)
	}
	return recorded.Status
}

// seedAnsibleConfigs stores a configuration at both scopes, which the recordings of its reads hold.
func seedAnsibleConfigs(t *testing.T, h *goldenHarness) {
	t.Helper()
	orgID, projectID := uuid.MustParse(h.named["organization_id"]), uuid.MustParse(h.families["projects"])
	for _, config := range []models.AnsibleConfig{{OrganizationID: &orgID}, {ProjectID: &projectID}} {
		config.ConfigContent, config.CreatedByID, config.UpdatedByID = "[defaults]\nforks = 10\n", h.userID, h.userID
		if err := h.db.Create(&config).Error; err != nil {
			t.Fatal(err)
		}
	}
}

const configurationDownload = "/api/v2/configuration-versions/:id/download"

func seedConfigurationArchive(t *testing.T, h *goldenHarness, objects *sync.Map) {
	t.Helper()
	version := models.ConfigurationVersion{WorkspaceID: h.families["workspaces"], Status: models.ConfigurationVersionStatusUploaded}
	if err := h.db.Create(&version).Error; err != nil {
		t.Fatal(err)
	}
	h.families["configuration-versions"] = version.ID
	objects.Store("/run-rights/"+version.TarballKey(), []byte("archive"))
}

// signedDownloads returns the links that the registry hands to Terraform, which sends nothing but the link.
func signedDownloads(t *testing.T, h *goldenHarness) map[string]string {
	t.Helper()
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, h.buildPath(path), http.NoBody)
		req.Header.Set("Authorization", "Bearer "+h.token)
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec
	}
	provider := get("/v1/providers/:namespace/:name/:version/download/linux/amd64")
	var links struct {
		Binary    string `json:"download_url"`
		Checksums string `json:"shasums_url"`
		Signature string `json:"shasums_signature_url"`
	}
	if err := json.Unmarshal(provider.Body.Bytes(), &links); err != nil {
		t.Fatalf("provider download: HTTP %d %s: %v", provider.Code, provider.Body, err)
	}
	return map[string]string{
		"provider binary":    links.Binary,
		"provider checksums": links.Checksums,
		"provider signature": links.Signature,
		"module archive":     get("/v1/modules/:namespace/:name/:provider/:version/download").Header().Get("X-Terraform-Get"),
	}
}

func seedRegistryReadTargets(t *testing.T, h *goldenHarness, objects *sync.Map) {
	t.Helper()
	var module models.Module
	if err := h.db.Preload("Organization").Order("name, id").Take(&module).Error; err != nil {
		t.Fatal(err)
	}
	var moduleVersion models.ModuleVersion
	if err := h.db.Where("module_id = ?", module.ID).Order("published_at DESC").Take(&moduleVersion).Error; err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	gzipper := gzip.NewWriter(&archive)
	tarball := tar.NewWriter(gzipper)
	if err := tarball.WriteHeader(&tar.Header{Name: "main.tf", Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := tarball.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipper.Close(); err != nil {
		t.Fatal(err)
	}
	const archivePath = "lookup/module.tar.gz"
	objects.Store("/run-rights/"+archivePath, archive.Bytes())
	if err := h.db.Model(&moduleVersion).Update("tarball_path", archivePath).Error; err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/v1/modules", "/v2/modules"} {
		h.prefixed[prefix] = map[string]string{
			"namespace": module.Organization.Name,
			"name":      module.Name,
			"provider":  module.Provider,
			"version":   moduleVersion.Version,
		}
	}

	var provider models.Provider
	if err := h.db.Order("(registry_name = 'private') DESC, name, id").Take(&provider, "organization_id = ?", module.OrganizationID).Error; err != nil {
		t.Fatal(err)
	}
	version, err := repository.NewProviderVersionRepository(h.db).GetLatest(provider.ID)
	if err != nil {
		t.Fatal(err)
	}
	var binary bytes.Buffer
	zipped := zip.NewWriter(&binary)
	if _, err := zipped.Create("terraform-provider-lookup"); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	const binaryPath = "lookup/provider.zip"
	const checksumsPath = "lookup/SHA256SUMS"
	const signaturePath = "lookup/SHA256SUMS.sig"
	checksum := fmt.Sprintf("%x", sha256.Sum256(binary.Bytes()))
	checksums := []byte(checksum + "  lookup-test.zip\n")
	publisher, err := openpgp.NewEntity("Registry test publisher", "", "lookup@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var signature, publicKey bytes.Buffer
	if err := openpgp.DetachSign(&signature, publisher, bytes.NewReader(checksums), nil); err != nil {
		t.Fatal(err)
	}
	armored, err := armor.Encode(&publicKey, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.Serialize(armored); err != nil {
		t.Fatal(err)
	}
	if err := armored.Close(); err != nil {
		t.Fatal(err)
	}
	key := models.GPGKey{OrganizationID: provider.OrganizationID, KeyID: publisher.PrimaryKey.KeyIdString(), ASCIIArmor: publicKey.String(), CreatedBy: h.userID}
	if err := h.db.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	objects.Store("/run-rights/"+binaryPath, binary.Bytes())
	objects.Store("/run-rights/"+checksumsPath, checksums)
	objects.Store("/run-rights/"+signaturePath, signature.Bytes())
	if err := h.db.Model(version).Updates(map[string]any{"shasums_path": checksumsPath, "shasums_sig_path": signaturePath, "key_id": key.KeyID}).Error; err != nil {
		t.Fatal(err)
	}
	platform := models.ProviderPlatform{ProviderVersionID: version.ID, OS: "linux", Arch: "amd64"}
	for _, existing := range version.Platforms {
		if existing.OS == platform.OS && existing.Arch == platform.Arch {
			platform = existing
			break
		}
	}
	platform.BinaryPath, platform.Filename, platform.Shasum = binaryPath, "lookup-test.zip", checksum
	if err := h.db.Save(&platform).Error; err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/v1/providers", "/v2/providers"} {
		h.prefixed[prefix] = map[string]string{
			"namespace": module.Organization.Name,
			"name":      provider.Name,
			"version":   version.Version,
		}
	}
}

type readFailure struct {
	failUserPreload bool
	failAt          int64
	failTable       string
	queries         atomic.Int64
	query           atomic.Pointer[failedReadQuery]
}

type failedReadQuery struct {
	table      string
	repository string
	visibility bool
	resource   bool
	inRequest  bool
}

// Inspect the query's caller before injecting the error. Only count queries
// made by the routed request, since the router also starts background workers.
// Authentication and statistics queries have their own response contracts.
func readQuerySite(tx *gorm.DB) *failedReadQuery {
	var stack [96]uintptr
	n := runtime.Callers(2, stack[:])
	frames := runtime.CallersFrames(stack[:n])
	site := &failedReadQuery{table: tx.Statement.Table, resource: true}
	teamVisibility := false
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, "/gin.(*Context).Next") ||
			strings.HasSuffix(frame.Function, "/gin.(*Engine).handleHTTPRequest") {
			site.inRequest = true
			break
		}
		switch {
		case strings.HasSuffix(frame.Function, "/handlers.teamViewerForCaller"),
			strings.HasSuffix(frame.Function, "/handlers.teamVisibleTo"),
			strings.HasSuffix(frame.Function, "/handlers.accessRowVisible"),
			strings.HasSuffix(frame.Function, "/handlers.authorizeRegistryRead"),
			strings.HasSuffix(frame.Function, "/handlers.writeRegistryMissing"),
			strings.HasSuffix(frame.Function, "/handlers.(*VCSConnectionHandlerV2).vcsAudience"):
			site.visibility = true
		case strings.HasSuffix(frame.Function, "/rbac.(*Service).SeesTeam"),
			strings.HasSuffix(frame.Function, "/rbac.(*Service).UserInOrg"):
			teamVisibility = true
		case strings.HasSuffix(frame.Function, ".ListOrganizationMemberships"),
			strings.HasSuffix(frame.Function, ".authTeamAs"):
			site.visibility = site.visibility || teamVisibility
		}
		if _, method, ok := strings.Cut(frame.Function, "/repository."); ok && strings.HasPrefix(method, "(*") {
			site.repository = "." + method
		}
		if strings.Contains(frame.Function, "/services/rbac.") ||
			strings.Contains(frame.Function, "/services/auth.") ||
			strings.Contains(frame.Function, "/services/apikey.") ||
			strings.Contains(frame.Function, "/api/middleware.") ||
			strings.HasSuffix(frame.Function, ".registryCaller") ||
			strings.HasSuffix(frame.Function, ".GetDownloadStats") {
			site.resource = false
		}
		if !more {
			break
		}
	}
	site.resource = site.resource && !site.visibility
	return site
}
