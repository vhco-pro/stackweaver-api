// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func names(files []sourceFile) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.name)
	}
	return out
}

// Which files of a directory a sync reads (#1320, D1): those directly in it in the order of their names,
// without the names that Ansible skips, whether they are files or directories.
func TestInventoryFiles_Directory(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	for _, name := range []string{
		"20-cloud.aws_ec2.yml", "10-hosts", "99-groups.yml", "Zone.ini", "hosts.toml", "a,b.ini",
		".hidden", ".d/hosts", "group_vars/all.yml", "host_vars/web1.yml",
		"vars_plugins/own.py", "collections/requirements.yml", "docs.md/deep",
		"x.pyc", "x.pyo", "x.swp", "x.bak", "x~", "x.rpm", "x.md", "x.txt", "x.rst", "x.orig", "ansible.cfg", "x.retry",
	} {
		writeFile(t, repo, "inventories/production/"+name, "content of "+name)
	}
	link(t, "../../shared/hosts", filepath.Join(repo, "inventories/production/50-shared"))
	writeFile(t, repo, "shared/hosts", "shared")
	link(t, "production", filepath.Join(repo, "inventories/current"))

	want := []string{"10-hosts", "20-cloud.aws_ec2.yml", "50-shared", "99-groups.yml", "Zone.ini", "a,b.ini", "hosts.toml"}
	for _, rel := range []string{"inventories/production", "inventories/production/", "./inventories//production", "inventories/current"} {
		t.Run(rel, func(t *testing.T) {
			var out bytes.Buffer
			files, err := inventoryFiles(repo, rel, &out)
			if err != nil {
				t.Fatal(err)
			}
			dir := "inventories/" + filepath.Base(rel) + "/"
			var wanted []string
			for _, name := range want {
				wanted = append(wanted, dir+name)
			}
			if got := names(files); !slices.Equal(got, wanted) {
				t.Errorf("the sync reads %q, want %q", got, wanted)
			}
			for _, f := range files {
				if f.path != filepath.Join(repo, f.name) {
					t.Errorf("%s is at %s", f.name, f.path)
				}
			}
			if got := string(files[2].content); got != "shared" {
				t.Errorf("the linked file holds %q", got)
			}
			for _, name := range []string{"collections", "vars_plugins"} {
				if !strings.Contains(out.String(), dir+name+" ") {
					t.Errorf("the log does not name %s:\n%s", name, out.String())
				}
			}
		})
	}
}

// What fails a sync of a directory before anything of it is read by Ansible.
func TestInventoryFiles_DirectoryRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		path    string
		refused []string
		prepare func(t *testing.T, repo string)
	}{
		"a deeper directory": {"prod", []string{"prod/eu", "deeper"}, func(t *testing.T, repo string) { writeFile(t, repo, "prod/eu/hosts", "web1\n") }},
		"a link to a directory": {"prod", []string{"prod/again", "deeper"}, func(t *testing.T, repo string) {
			link(t, "../stage", filepath.Join(repo, "prod", "again"))
			link(t, "../prod", filepath.Join(repo, "stage", "again"))
		}},
		"a link to nothing": {"prod", []string{"prod/later"}, func(t *testing.T, repo string) { link(t, "none", filepath.Join(repo, "prod", "later")) }},
		"no inventory file": {"empty", []string{"The inventory directory empty holds no inventory file"}, func(t *testing.T, repo string) {
			writeFile(t, repo, "empty/README.md", "")
			writeFile(t, repo, "empty/group_vars/all.yml", "")
		}},
		"too many files": {"many", []string{"201", "200"}, func(t *testing.T, repo string) {
			for i := range 201 {
				writeFile(t, repo, fmt.Sprintf("many/%03d", i), "")
			}
		}},
		"a script": {"prod", []string{"prod/50-script.sh", "script"}, func(t *testing.T, repo string) {
			writeFile(t, repo, "prod/50-script.sh", "#!/bin/sh\necho {}\n")
			chmodX(t, filepath.Join(repo, "prod", "50-script.sh"))
		}},
		"too much to read": {"large", []string{"large", "64 MiB"}, func(t *testing.T, repo string) {
			writeFile(t, repo, "shared/hosts", "")
			if err := os.Truncate(filepath.Join(repo, "shared", "hosts"), maxInventoryBytes/2+1); err != nil {
				t.Fatal(err)
			}
			writeFile(t, repo, "large/group_vars/all.yml", "")
			for _, name := range []string{"a", "b"} { // one file, read twice
				link(t, "../shared/hosts", filepath.Join(repo, "large", name))
			}
		}},
		"a link to the root":               {"here", []string{"root of the repository"}, func(t *testing.T, repo string) { link(t, ".", filepath.Join(repo, "here")) }},
		"a hidden link to the root, below": {"stage/.up", []string{"root of the repository"}, func(t *testing.T, repo string) { link(t, "..", filepath.Join(repo, "stage", ".up")) }},
		"the root":                         {".", []string{"root of the repository"}, nil},
		"the root, spelled out":            {"prod/..", []string{"root of the repository"}, nil},
		"git's own directory":              {".git", []string{".git"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			repo := filepath.Join(t.TempDir(), "repo")
			writeFile(t, repo, ".git/config", "[core]")
			writeFile(t, repo, "prod/hosts", "web1\n")
			writeFile(t, repo, "stage/hosts", "web2\n")
			if tc.prepare != nil {
				tc.prepare(t, repo)
			}
			files, err := inventoryFiles(repo, tc.path, &bytes.Buffer{})
			if err == nil {
				t.Fatalf("the sync reads %q", names(files))
			}
			for _, part := range tc.refused {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("err = %v, want one that names %q", err, part)
				}
			}
		})
	}
}

// Exactly 200 files are read, and a script under a name that Ansible skips stops nothing.
func TestInventoryFiles_DirectoryTaken(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	for i := range 200 {
		writeFile(t, repo, fmt.Sprintf("many/%03d", i), "")
	}
	writeFile(t, repo, "many/refresh.sh.bak", "#!/bin/sh\n")
	chmodX(t, filepath.Join(repo, "many", "refresh.sh.bak"))
	files, err := inventoryFiles(repo, "many", &bytes.Buffer{})
	if err != nil || len(files) != 200 {
		t.Errorf("the sync reads %d files, %v; want 200", len(files), err)
	}
}

// syncDirectory runs a sync of the directory prod of a repository with the files, and with cmd as the
// artifacts' inventory member.
func syncDirectory(t *testing.T, files map[string]string, cmd *runnercontract.InventoryCommand) (*captureAPI, Result) {
	t.Helper()
	a := newGitHost(t)
	commit := a.commit("org/inventory", files, nil)
	f := inventoryCapture(a)
	f.arts.InventoryPath = "prod"
	f.arts.AzureSubscriptionID, f.arts.AzureBindingSubscriptionID = "of-the-organization", "of-the-binding"
	if f.arts.Inventory = cmd; cmd != nil {
		f.arts.Clone.Branch, f.arts.Clone.Commit = "main", commit
	}
	res, _ := f.run(t)
	return f, res
}

// A sync gives ansible-inventory every file of the directory by name, counts the variable files beside
// them, and masks what any of them holds (#1320).
func TestInventoryDirectory_Sync(t *testing.T) {
	args := filepath.Join(t.TempDir(), "args")
	fakeAnsibleInventory(t, "#!/bin/sh\nprintf '%s\\n' \"$@\" > '"+args+"'\necho 'seen first-marker and second-marker' >&2\necho '{\"_meta\":{\"hostvars\":{}}}'\n")
	f, res := syncDirectory(t, map[string]string{
		"prod/20-db.ini": "[db]\ndb1 ansible_password=second-marker\n", "prod/10-web.yml": "web:\n  vars:\n    ansible_password: first-marker\n",
		"prod/group_vars/web.yml": lfsPointer, "group_vars/web.yml": lfsPointer, "prod/README.md": "",
	}, nil)
	if res.Status != "completed" {
		t.Fatalf("the sync ended %q: %s", res.Status, res.ErrorMessage)
	}
	data, err := os.ReadFile(args) //nolint:gosec // G304: written by the stub above
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(got) != 6 || got[0] != "-i" || !strings.HasSuffix(got[1], "/prod/10-web.yml") || got[2] != "-i" || !strings.HasSuffix(got[3], "/prod/20-db.ini") {
		t.Errorf("ansible-inventory got %q", got)
	}
	if want := "$ ansible-inventory -i prod/10-web.yml -i prod/20-db.ini --list --export"; !strings.Contains(f.output.String(), want) {
		t.Errorf("the log does not hold %q:\n%s", want, f.output.String())
	}
	if f.complete.WorkResult.Manifest.LFSPointerCount != 1 {
		t.Errorf("%d pointers, want the one beside the files", f.complete.WorkResult.Manifest.LFSPointerCount)
	}
	for _, marker := range []string{"first-marker", "second-marker"} {
		if strings.Contains(f.output.String()+f.complete.WorkResult.Stderr, marker) {
			t.Errorf("the sync reports %s", marker)
		}
	}
}

// A directory that cannot be read as a whole fails the sync with the name of what is wrong, before
// Ansible starts.
func TestInventoryDirectory_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"a pointer":          {map[string]string{"prod/hosts": "web1\n", "prod/more.ini": lfsPointer}, "The inventory file prod/more.ini is a Git LFS pointer"},
		"a deeper directory": {map[string]string{"prod/hosts": "web1\n", "prod/eu/hosts": "web2\n"}, "prod/eu"},
		"no inventory file":  {map[string]string{"prod/README.md": "web1\n"}, "The inventory directory prod holds no inventory file"},
		"two subscriptions": {
			map[string]string{"prod/a.azure_rm.yml": "plugin: azure_rm\n", "prod/b.azure_rm.yml": "plugin: azure_rm\nauth_source: cli\n"},
			"prod/a.azure_rm.yml and prod/b.azure_rm.yml",
		},
	} {
		t.Run(name, func(t *testing.T) {
			record := recordingEngine(t)
			_, res := syncDirectory(t, tc.files, nil)
			if res.Status != "failed" || !strings.Contains(res.ErrorMessage, tc.want) {
				t.Errorf("the sync ended %q: %s; want a failure that names %q", res.Status, res.ErrorMessage, tc.want)
			}
			if started(t, record) {
				t.Error("ansible-inventory was started")
			}
		})
	}
}

// Which subscription the files of a directory are read in (#1320, D3).
func TestAzureSubscription_Directory(t *testing.T) {
	const pod, cli, own = "plugin: azure_rm\n", "plugin: azure.azcollection.azure_rm\nauth_source: cli\n", "plugin: azure_rm\nsubscription_id: own\n"
	for name, tc := range map[string]struct {
		files   []string
		binding string
		want    string
		fails   bool
	}{
		"each its own":                     {[]string{own, "plugin: azure_rm\nsubscription_id: other\n"}, "binding", "", false},
		"one its own, one the identity's":  {[]string{own, pod}, "binding", "binding", false},
		"one the organization's, one own":  {[]string{cli, own}, "binding", "organization", false},
		"both the identity's":              {[]string{pod, pod}, "binding", "binding", false},
		"the identity's and another":       {[]string{pod, cli}, "binding", "", true},
		"both the organization's":          {[]string{pod, cli}, "", "organization", false},
		"beside a list of hosts":           {[]string{"[web]\nweb1\n", pod, "all: {}\n"}, "binding", "binding", false},
		"none of Azure":                    {[]string{"[web]\nweb1\n", "plugin: aws_ec2\n"}, "binding", "", false},
		"one this reader refuses":          {[]string{pod, pod + pod}, "binding", "", true},
		"one it refuses, with its own":     {[]string{pod, own + "subscription_id: own\n"}, "binding", "", true},
		"only one, which it refuses":       {[]string{"all: {}\n", cli + "auth_source: auto\n"}, "binding", "", true},
		"a list this reader refuses":       {[]string{pod, "all: {}\nall: {}\n"}, "binding", "binding", false},
		"a single file, as for a file":     {[]string{"[web]\nweb1\n"}, "binding", "organization", false},
		"a single file with its own value": {[]string{own}, "binding", "own", false},
	} {
		t.Run(name, func(t *testing.T) {
			var files []sourceFile
			for i, content := range tc.files {
				files = append(files, sourceFile{name: fmt.Sprintf("prod/%d.yml", i), content: []byte(content)})
			}
			got, err := azureSubscription(files, tc.binding, "organization")
			if got != tc.want || (err != nil) != tc.fails {
				t.Errorf("the subscription is %q, %v; want %q and an error = %t", got, err, tc.want, tc.fails)
			}
		})
	}
}

// A cloud credential is used with a directory when every plugin in it is one of its cloud or constructed.
// In every other case it is neither written nor handed to a process (#1320, AC-05).
func TestFileSyncCredential_Directory(t *testing.T) {
	const cloud = "plugin: google.cloud.gcp_compute\n"
	gcp := func() *runnercontract.InventoryCommand {
		return &runnercontract.InventoryCommand{
			CredentialType: "gcp", Files: map[string]string{"gcp-service-account.json": `{"private_key":"marker"}`},
			Env: []string{"GOOGLE_APPLICATION_CREDENTIALS=" + runnercontract.SecretDirPlaceholder + "/gcp-service-account.json"},
		}
	}
	for name, tc := range map[string]struct {
		files   map[string]string
		refused string // what the message names, empty for a directory that is taken
	}{
		"two of its cloud and constructed": {files: map[string]string{
			"b.gcp.yml": cloud, "c.gcp.yaml": "plugin: gcp_compute\n", "hosts.ini": "[web]\nweb1\n", "static.yml": "all: {}\n",
			"x.yml": "plugin: constructed\n", "y.yml": "plugin: ansible.builtin.constructed\n",
		}},
		"another cloud":          {map[string]string{"a.yml": cloud, "b.yml": "plugin: amazon.aws.aws_ec2\n"}, "prod/b.yml names amazon.aws.aws_ec2"},
		"a plugin of the team":   {map[string]string{"a.yml": cloud, "b.yml": "plugin: acme.tools.hosts\n"}, "prod/b.yml names acme.tools.hosts"},
		"a plugin of no text":    {map[string]string{"a.yml": cloud, "b.yml": "plugin: [gcp_compute]\n"}, "prod/b.yml cannot be told"},
		"a plugin read two ways": {map[string]string{"a.yml": cloud, "b.yml": "plugin: acme.tools.hosts\n!!binary cGx1Z2lu: constructed\n"}, "prod/b.yml cannot be told"},
		"its cloud in no YAML":   {map[string]string{"a.json": `{"plugin": "gcp_compute"}`}, "no file of the directory"},
		"a plugin given twice":   {map[string]string{"a.yml": cloud, "b.yml": "plugin: constructed\nplugin: acme.tools.hosts\n"}, "prod/b.yml"},
		"YAML we cannot read":    {map[string]string{"a.yml": cloud, "b.yaml": "plugin: [\n"}, "prod/b.yaml"},
		"constructed by itself":  {map[string]string{"b.yml": "plugin: constructed\n"}, "no file of the directory"},
		"only hosts":             {map[string]string{"hosts.ini": "[web]\nweb1\n"}, "no file of the directory"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{}
			for file, content := range tc.files {
				files["prod/"+file] = content
			}
			record := recordingEngine(t)
			_, res := syncDirectory(t, files, gcp())
			taken := tc.refused == ""
			if (res.Status == "completed") != taken || !strings.Contains(res.ErrorMessage, tc.refused) {
				t.Errorf("the sync ended %q: %s", res.Status, res.ErrorMessage)
			}
			if got := started(t, record); got != taken {
				t.Errorf("ansible-inventory was started = %t", got)
			}

			// The same files and the step that writes the credential, whose directory the sync removes.
			repo := filepath.Join(t.TempDir(), "repo")
			writeFile(t, repo, "README", "")
			for _, name := range slices.Sorted(maps.Keys(files)) {
				writeFile(t, repo, name, files[name])
			}
			for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-q", "-m", "files"}, {"update-ref", "refs/remotes/origin/main", "HEAD"}} {
				gitIn(t, repo, args...)
			}
			read, err := inventoryFiles(repo, "prod", &bytes.Buffer{})
			if err != nil {
				t.Fatal(err)
			}
			secrets, err := executor.NewSecretDir(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cl := &cloner{env: os.Environ()}
			head, err := cl.localGit(t.Context(), repo, "rev-parse", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			arts := &runnercontract.WorkItemArtifacts{
				InventoryPath: "prod", Inventory: gcp(),
				Clone: &runnercontract.CloneSource{Branch: "main", Commit: strings.TrimSpace(string(head))},
			}
			_, err = credentialEnv(t.Context(), cl, arts, repo, read, secrets)
			if (err == nil) != taken {
				t.Errorf("the credential's step gives %v", err)
			}
			if _, err := os.Stat(filepath.Join(secrets.Dir(), "gcp-service-account.json")); (err == nil) != taken {
				t.Errorf("the key is written = %t", err == nil)
			}
		})
	}
}
