// Copyright (c) 2027 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build integration

package handlers

import (
	"archive/zip"
	"bytes"
)

// providerArchive is a provider package whose executable holds content.
func providerArchive(content string) []byte {
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	file, err := w.Create("terraform-provider-test")
	if err == nil {
		_, err = file.Write([]byte(content))
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		panic(err)
	}
	return archive.Bytes()
}
