// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// maxInventoryFiles bounds the files of an inventory directory.
const maxInventoryFiles = 200

// maxInventoryBytes bounds what the files of an inventory directory hold together. Links can lead to one
// large file many times, and each counts.
const maxInventoryBytes = 64 << 20

// ignoredExtensions are those that Ansible skips in an inventory directory, the default of its
// INVENTORY_IGNORE_EXTS. TestInventoryEngine_Directory compares the two.
var ignoredExtensions = []string{".pyc", ".pyo", ".swp", ".bak", "~", ".rpm", ".md", ".txt", ".rst", ".orig", ".cfg", ".retry"}

var errInventoryRoot = errors.New("the inventory path is the root of the repository; move the inventory files to a directory and use its path")

// sourceFile is a file that a sync gives to ansible-inventory.
type sourceFile struct {
	name    string // its path in the repository
	path    string // where the clone has it
	content []byte
}

// inventoryFiles are the files of the clone repo that the inventory path rel stands for: the file itself,
// or those directly in the directory, in the order in which Ansible reads them (#1320, D1).
// ansible-inventory gets each by name, so what is checked is what it reads. It follows links, in a file's
// own path and in the group_vars and host_vars it reads beside it, so a clone with a link that leaves the
// repository is refused, as is anything but a regular file and a script.
func inventoryFiles(repo, rel string, out io.Writer) ([]sourceFile, error) {
	at, err := within(repo, rel)
	if err != nil {
		return nil, err
	}
	if r, err := filepath.Rel(repo, at); err != nil || r == ".git" || strings.HasPrefix(r, ".git"+string(filepath.Separator)) {
		return nil, fmt.Errorf("refusing the inventory path %q: .git holds no inventory", rel)
	} else if r == "." {
		return nil, errInventoryRoot
	}
	if err := refuseOutsideLinks(repo); err != nil {
		return nil, err
	}
	info, err := os.Stat(at)
	if err != nil {
		return nil, fmt.Errorf("inventory file not found at path: %s", rel)
	}
	if root, err := os.Stat(repo); err != nil {
		return nil, fmt.Errorf("reading the repository: %w", err)
	} else if os.SameFile(root, info) { // through a link
		return nil, errInventoryRoot
	}
	if !info.IsDir() {
		f, err := readSource(at, rel, info)
		if err != nil {
			return nil, err
		}
		return []sourceFile{f}, nil
	}
	return directoryFiles(at, path.Clean(filepath.ToSlash(rel)), out)
}

// directoryFiles are the inventory files directly in the directory at, which the repository has as rel.
func directoryFiles(at, rel string, out io.Writer) ([]sourceFile, error) {
	entries, err := os.ReadDir(at) // in the order of their names, as Ansible
	if err != nil {
		return nil, fmt.Errorf("reading the inventory directory %s: %w", rel, err)
	}
	var files []sourceFile
	count, size := 0, int64(0)
	for _, entry := range entries {
		name := path.Join(rel, entry.Name())
		info, err := os.Stat(filepath.Join(at, entry.Name()))
		isDir := err == nil && info.IsDir()
		if isDir && (entry.Name() == "collections" || entry.Name() == "vars_plugins") {
			_, _ = fmt.Fprintf(out, "%s is not read: it holds no inventory.\n", name)
			continue
		}
		if ansibleSkips(entry.Name()) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inventory file not found at path: %s", name)
		}
		if isDir {
			return nil, fmt.Errorf("the inventory directory %s holds the directory %s, and files in a deeper directory are not read; move them up, or make another inventory of it", rel, name)
		}
		if count++; count > maxInventoryFiles {
			continue
		}
		if size += info.Size(); size > maxInventoryBytes {
			return nil, fmt.Errorf("the inventory files of the directory %s are larger than %d MiB together, the most a sync reads", rel, maxInventoryBytes>>20)
		}
		f, err := readSource(filepath.Join(at, entry.Name()), name, info)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	switch {
	case count > maxInventoryFiles:
		return nil, fmt.Errorf("the inventory directory %s holds %d inventory files; a sync reads at most %d", rel, count, maxInventoryFiles)
	case count == 0:
		return nil, fmt.Errorf("The inventory directory %s holds no inventory file", rel) //nolint:staticcheck,revive // ST1005: a sentence the user reads as the sync's outcome
	}
	return files, nil
}

// ansibleSkips reports whether Ansible reads no inventory from an entry of that name in an inventory
// directory.
func ansibleSkips(name string) bool {
	name = strings.TrimSuffix(name, "\n") // its rule ends at the end or before a last line break
	return strings.HasPrefix(name, ".") || name == "group_vars" || name == "host_vars" || name == "vars_plugins" ||
		slices.ContainsFunc(ignoredExtensions, func(ext string) bool { return strings.HasSuffix(name, ext) })
}

// readSource reads the inventory file at, which the repository has as name.
func readSource(at, name string, info os.FileInfo) (sourceFile, error) {
	if !info.Mode().IsRegular() {
		return sourceFile{}, fmt.Errorf("the inventory path %s is not a regular file", name)
	}
	content, err := os.ReadFile(at) //nolint:gosec // G304: a file of this work item's own clone
	if err != nil {
		return sourceFile{}, fmt.Errorf("reading the inventory file: %w", err)
	}
	if info.Mode()&0o111 != 0 && bytes.HasPrefix(content, []byte("#!")) {
		return sourceFile{}, fmt.Errorf("the inventory file %s is a script, which a sync does not run; commit a static inventory or a plugin configuration", name)
	}
	return sourceFile{name: name, path: at, content: content}, nil
}
