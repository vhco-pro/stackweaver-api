// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// ansible-galaxy keeps a script's execute permission when it builds a collection from a directory, so
// a cached Git source has to come out of its archive with it.
func TestExtractTarGzKeepsExecutableFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.tar.gz")
	f, err := os.Create(path) //nolint:gosec // G304: the test's directory
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	modes := map[string]int64{"source/files/run.sh": 0o775, "source/README.md": 0o664}
	for name, mode := range modes {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: 1, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte("x"))
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	dir := t.TempDir()
	if err := extractTarGz(path, dir); err != nil {
		t.Fatal(err)
	}
	for name, mode := range modes {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := info.Mode()&0o100 != 0, mode&0o100 != 0; got != want {
			t.Errorf("%s: mode %v, want executable = %t", name, info.Mode(), want)
		}
	}
}
