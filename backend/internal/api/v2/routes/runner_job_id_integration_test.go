// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package routes_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	v2routes "github.com/michielvha/stackweaver/backend/internal/api/v2/routes"
	"github.com/michielvha/stackweaver/core/models"
)

// TestRunnerRoutes_OneSpellingOfAJobID proves that the routes of a launcher take a job's ID only as the API writes
// it, and store nothing for another spelling: tokens and records are bound to the text of the ID.
func TestRunnerRoutes_OneSpellingOfAJobID(t *testing.T) {
	f := newReportFixture(t, v2routes.KeyQueues{})
	id := f.job.ID.String()
	count := func(model any) (n int64) {
		t.Helper()
		if err := f.db.Model(model).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	keys, events := count(&models.APIKey{}), count(&models.AnsibleJobEvent{})
	claim := fmt.Sprintf(`{"runner_id":%q,"attempt":1}`, f.runner.ID)
	for name, spelling := range map[string]string{
		"upper case": strings.ToUpper(id), "no hyphens": strings.ReplaceAll(id, "-", ""), "braces": "%7B" + id + "%7D", "urn": "urn:uuid:" + id,
	} {
		for route, call := range map[string]struct{ token, body string }{
			"start":    {f.launcher, claim},
			"token":    {f.launcher, claim},
			"complete": {f.launcher, fmt.Sprintf(`{"runner_id":%q,"attempt":1,"status":"failed","error_message":"no start"}`, f.runner.ID)},
		} {
			w := f.serve(f.request(http.MethodPost, "/api/v2/runner/jobs/"+spelling+"/"+route, call.token, call.body))
			if w.Code != http.StatusBadRequest {
				t.Errorf("%s of a job ID with %s answered %d: %s, want 400", route, name, w.Code, w.Body)
			}
		}
	}
	if k, e := count(&models.APIKey{}), count(&models.AnsibleJobEvent{}); k != keys || e != events {
		t.Errorf("the refused requests left %d tokens and %d events, want %d and %d", k, e, keys, events)
	}
	if w := f.serve(f.output(f.job, f.jobToken, "stdout", "line")); w.Code != http.StatusOK {
		t.Errorf("a report with the ID as the API writes it answered %d: %s", w.Code, w.Body)
	}
	if w := f.serve(f.request(http.MethodGet, "/api/v2/runner/jobs/"+f.run.ID+"/status", f.launcher, "")); w.Code != http.StatusOK {
		t.Errorf("the status of a run answered %d: %s", w.Code, w.Body)
	}
}
