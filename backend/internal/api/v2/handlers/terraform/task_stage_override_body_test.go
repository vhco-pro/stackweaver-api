// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package terraform

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBindOverride(t *testing.T) {
	bind := func(body string) (string, error) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(body))
		var request struct {
			Comment string `json:"comment"`
		}
		err := bindOverride(c, &request)
		return request.Comment, err
	}
	for body, want := range map[string]string{
		"": "", "\n": "", "{}": "", `{"comment":"checked"}`: "checked", "{\"comment\":\"checked\"}\n": "checked",
	} {
		if got, err := bind(body); err != nil || got != want {
			t.Errorf("binding %q = %q, %v, want %q", body, got, err, want)
		}
	}
	for _, body := range []string{`{"comment":42}`, `{"comment":"x"`, `{"comment":"x"} junk`, `{"comment":"x"}{}`, `{"comment":"x"}}`, `{"comment":"x"} 1`} {
		if got, err := bind(body); err == nil {
			t.Errorf("binding %q = %q, want an error", body, got)
		}
	}
}
