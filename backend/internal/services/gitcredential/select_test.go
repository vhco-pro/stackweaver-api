// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package gitcredential

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/models"
)

func TestNormalizeRequest(t *testing.T) {
	valid := []struct{ protocol, host, path, wantHost, wantPath string }{
		{"https", "GitHub.com", "/acme/modules.git", "github.com", "acme/modules"},
		{"https", "git.example.com:443", "acme/repo", "git.example.com", "acme/repo"},
		{"https", "git.example.com:8443", "acme/repo/", "git.example.com:8443", "acme/repo"},
		{"ssh", "git.example.com:22", "acme/repo.git", "git.example.com", "acme/repo"},
		{"ssh", "git.example.com:2222", "/group/sub/repo", "git.example.com:2222", "group/sub/repo"},
		{"https", "dev.azure.com", "acme/My Project/_git/mod", "dev.azure.com", "acme/My Project/_git/mod"},
		{"ssh", "ssh.dev.azure.com", "v3/acme/My%20Project/mod", "ssh.dev.azure.com", "v3/acme/My%20Project/mod"},
		{"https", "git.example.com", "acme/100% done", "git.example.com", "acme/100% done"},
	}
	for _, tc := range valid {
		r, err := NormalizeRequest(tc.protocol, tc.host, tc.path)
		if err != nil || r.Host != tc.wantHost || r.Path != tc.wantPath {
			t.Errorf("NormalizeRequest(%q, %q, %q) = %+v, %v", tc.protocol, tc.host, tc.path, r, err)
		}
	}
	for _, tc := range []struct{ protocol, host, path string }{
		{"http", "git.example.com", "acme/repo"},
		{"https", "", "acme/repo"},
		{"https", "git.example.com", ""},
		{"https", "git.example.com", "acme/../other/repo"},
		{"https", "user@git.example.com", "acme/repo"},
		{"ssh", "git.example.com", "acme//repo"},
		{"https", "git.example.com", "acme/repo "},
		{"https", "git.example.com", "acme/repo .git"},
		{"https", "git.example.com", " acme/repo"},
		{"https", "git.example.com", "acme /repo"},
		{"https", "git.example.com", "acme/%2e%2e/other/repo"},
		{"https", "git.example.com", "acme/.%2E/other/repo"},
		{"https", "git.example.com", "acme/%252e%252e/other/repo"},
		{"https", "git.example.com", "acme/..%2fother/repo"},
		{"https", "git.example.com", "acme/x%5c..%5cother"},
		{"https", "git.example.com", "acme/x%00/repo"},
		{"https", "git.example.com", "acme/x\r/repo"},
		{"https", "git.example.com", "acme/100%/%2e%2e/other"},
		{"https", "git.example.com", "acme/%" + strings.Repeat("25", 10) + "2e"},
	} {
		if r, err := NormalizeRequest(tc.protocol, tc.host, tc.path); err == nil {
			t.Errorf("NormalizeRequest(%q, %q, %q) = %+v, want an error", tc.protocol, tc.host, tc.path, r)
		}
	}
}

func granted(id, kind, host, prefix string, level models.GitCredentialGrantLevel, age int) models.GrantedGitCredential {
	return models.GrantedGitCredential{
		Credential: models.GitCredential{ID: id, Kind: kind, Host: host, PathPrefix: prefix, CreatedAt: time.Unix(int64(1000-age), 0)},
		Level:      level,
	}
}

func TestSelect(t *testing.T) {
	https := models.GitCredentialKindHTTPSToken
	app := models.GitCredentialKindGitHubApp
	key := models.GitCredentialKindSSHKey
	ws, proj, glob := models.GitCredentialGrantWorkspace, models.GitCredentialGrantProject, models.GitCredentialGrantGlobal
	cases := []struct {
		name              string
		protocol, host, p string
		creds             []models.GrantedGitCredential
		want              string // "" for no grant
	}{
		{"no credentials", "https", "git.example.com", "acme/repo", nil, ""},
		{
			"host mismatch", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "other.example.com", "", ws, 1)},
			"",
		},
		{
			"protocol picks kind", "ssh", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "", ws, 1)},
			"",
		},
		{
			"https token matches host", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "", glob, 1)},
			"a",
		},
		{
			"default port on credential host", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com:443", "", glob, 1)},
			"a",
		},
		{
			"non-default port must match", "https", "git.example.com:8443", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "", glob, 1)},
			"",
		},
		{
			"prefix is whole segments", "https", "git.example.com", "acme-evil/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "acme", ws, 1)},
			"",
		},
		{
			"prefix matches below", "https", "git.example.com", "acme/modules/vpc",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "acme/modules", ws, 1)},
			"a",
		},
		{
			"prefix compares case-insensitively", "https", "github.com", "Acme/Repo",
			[]models.GrantedGitCredential{granted("a", app, "github.com", "acme", ws, 1)},
			"a",
		},
		{
			"prefix equal to full path", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("a", https, "git.example.com", "acme/repo", ws, 1)},
			"a",
		},
		{
			"ssh key without host matches any host", "ssh", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("k", key, "", "", glob, 1)},
			"k",
		},
		{
			"set host beats empty host", "ssh", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("any", key, "", "", ws, 5), granted("host", key, "git.example.com", "", glob, 1)},
			"host",
		},
		{
			"longer prefix beats grant level", "https", "git.example.com", "acme/modules/vpc",
			[]models.GrantedGitCredential{granted("short", https, "git.example.com", "acme", ws, 5), granted("long", https, "git.example.com", "acme/modules", glob, 1)},
			"long",
		},
		{
			"workspace beats project beats global", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("g", https, "git.example.com", "acme", glob, 9), granted("p", https, "git.example.com", "acme", proj, 8), granted("w", https, "git.example.com", "acme", ws, 1)},
			"w",
		},
		{
			"project beats global", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("g", https, "git.example.com", "", glob, 9), granted("p", https, "git.example.com", "", proj, 1)},
			"p",
		},
		{
			"oldest wins a full tie", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("young", https, "git.example.com", "", ws, 1), granted("old", https, "git.example.com", "", ws, 9)},
			"old",
		},
		{
			"id breaks an equal age", "https", "git.example.com", "acme/repo",
			[]models.GrantedGitCredential{granted("b", https, "git.example.com", "", ws, 3), granted("a", https, "git.example.com", "", ws, 3)},
			"a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := NormalizeRequest(tc.protocol, tc.host, tc.p)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := Select(r, tc.creds)
			if tc.want == "" {
				if ok {
					t.Fatalf("Select chose %s, want no grant", got.Credential.ID)
				}
				return
			}
			if !ok || got.Credential.ID != tc.want {
				t.Fatalf("Select = %s (%v), want %s", got.Credential.ID, ok, tc.want)
			}
		})
	}
}

func TestRepositoryPath(t *testing.T) {
	for in, want := range map[string]string{"acme/repo": "acme/repo", "acme/modules/vpc": "acme/modules"} {
		if got, err := GitHubRepository(in); err != nil || got != want {
			t.Errorf("GitHubRepository(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"acme", "acme/my repo"} {
		if got, err := GitHubRepository(in); err == nil {
			t.Errorf("GitHubRepository(%q) = %q, want an error", in, got)
		}
	}
}

// gitAsks returns the host and path Git names to its credential helper for a repository address.
func gitAsks(t *testing.T, address string) (host, path string) {
	t.Helper()
	dir := t.TempDir()
	asked := filepath.Join(dir, "asked")
	helper := filepath.Join(dir, "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\ncat > '"+asked+"'\n"), 0o700); err != nil { //nolint:gosec // G306: Git runs it
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "git", "-c", "credential.helper=", "-c", "credential.helper="+helper, //nolint:gosec // G204: fixed arguments of the test
		"-c", "credential.useHttpPath=true", "credential", "fill")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	cmd.Stdin = strings.NewReader("url=" + address + "\n\n")
	_ = cmd.Run()                    // it fails, because the helper gives no password
	lines, err := os.ReadFile(asked) //nolint:gosec // G304: a file of the test
	if err != nil {
		t.Fatalf("Git did not ask its helper for %s: %v", address, err)
	}
	for line := range strings.Lines(string(lines)) {
		key, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		switch key {
		case "host":
			host = value
		case "path":
			path = value
		}
	}
	return host, path
}

func TestSelect_ServesWhatGitAsksFor(t *testing.T) {
	cases := []struct {
		name, prefix, address string
		served                bool
	}{
		{"a project with a space", "acme/My Project", "https://dev.azure.com/acme/My%20Project/_git/mod", true},
		{"the organization above it", "acme", "https://acme@dev.azure.com/acme/My%20Project/_git/mod", true},
		{"a repository with a space", "acme/My Project", "https://dev.azure.com/acme/My%20Project/_git/the%20mod", true},
		{"a longer name", "acme/My Project", "https://dev.azure.com/acme/My%20Project%20Two/_git/mod", false},
		{"a shorter name", "acme/My Project", "https://dev.azure.com/acme/My/_git/mod", false},
		{"two spaces", "acme/My Project", "https://dev.azure.com/acme/My%20%20Project/_git/mod", false},
		{"a plus sign", "acme/My Project", "https://dev.azure.com/acme/My+Project/_git/mod", false},
		{"a tab", "acme/My Project", "https://dev.azure.com/acme/My%09Project/_git/mod", false},
		{"a name that holds the percent form", "acme/My Project", "https://dev.azure.com/acme/My%2520Project/_git/mod", false},
		{"a stored percent form", "acme/My%20Project", "https://dev.azure.com/acme/My%20Project/_git/mod", false},
		{"a space at the end of a name", "acme/My Project", "https://dev.azure.com/acme/My%20Project%20/_git/mod", false},
		{"the way up", "acme/My Project", "https://dev.azure.com/acme/My%20Project%2F..%2FOther/_git/mod", false},
		{"the way up, encoded twice", "acme/My Project", "https://dev.azure.com/acme/My%20Project/%252e%252e/Other/_git/mod", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cred := models.GitCredential{ID: "c", Name: "c", Kind: models.GitCredentialKindHTTPSToken, Host: "dev.azure.com", PathPrefix: tc.prefix}
			if err := cred.Validate(); err != nil {
				t.Fatal(err)
			}
			host, path := gitAsks(t, tc.address)
			r, err := NormalizeRequest(ProtocolHTTPS, host, path)
			ok := false
			if err == nil {
				_, ok = Select(r, []models.GrantedGitCredential{{Credential: cred}})
			}
			if ok != tc.served {
				t.Fatalf("Git asked for %q: served = %v (%v), want %v", path, ok, err, tc.served)
			}
		})
	}
}
