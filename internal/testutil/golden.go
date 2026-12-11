// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package testutil holds helpers shared by Barnacle tests.
//
// Golden inputs live in testdata/ next to the package under test. Expected
// output is a sibling file. The first line of an input is a source note:
//
//	# source: <device and OS, or the fixture name>
//
// That line is not part of the bytes the parser sees. -update rewrites the
// expected file. CI does not pass -update. The flag is registered by this
// package, so pass it to the package under test:
//
//	go test ./internal/testutil -update
package testutil

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// update rewrites golden files when true. The default is false.
var update = flag.Bool("update", false, "rewrite golden files")

// ReadInput reads a golden input file. The first line must be
// "# source: <name>". source is that name, and body is the rest of the
// file, which is what a parser reads.
func ReadInput(path string) (source string, body []byte, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("read input %s: %w", path, err)
	}
	line, rest, ok := bytes.Cut(data, []byte("\n"))
	if !ok {
		return "", nil, fmt.Errorf("read input %s: missing source header", path)
	}
	const prefix = "# source: "
	if !bytes.HasPrefix(line, []byte(prefix)) {
		return "", nil, fmt.Errorf("read input %s: first line must be %q", path, "# source: <name>")
	}
	source = strings.TrimSpace(strings.TrimPrefix(string(line), prefix))
	if source == "" {
		return "", nil, fmt.Errorf("read input %s: empty source header", path)
	}
	return source, rest, nil
}

// Check compares got with the file at path.
// When update is false, a missing file or a byte mismatch returns an error
// and the file is left unchanged.
// When update is true, Check writes got to path and returns nil.
func Check(path string, got []byte, update bool) error {
	if update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("golden %s: %w", path, err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			return fmt.Errorf("golden %s: %w", path, err)
		}
		return nil
	}
	want, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("golden %s: %w", path, err)
	}
	if !bytes.Equal(want, got) {
		return fmt.Errorf("golden %s: mismatch\nwant: %q\ngot:  %q", path, want, got)
	}
	return nil
}

// Golden compares got with the golden file at path and fails the test on
// mismatch. It rewrites the file only when -update is set.
func Golden(t *testing.T, path string, got []byte) {
	t.Helper()
	if err := Check(path, got, *update); err != nil {
		t.Fatal(err)
	}
}
