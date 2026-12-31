// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package testutil_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestReadInputMissingFile(t *testing.T) {
	if _, _, err := testutil.ReadInput(filepath.Join(t.TempDir(), "missing.input")); err == nil {
		t.Fatal("missing input succeeded")
	}
}

func TestCheckUpdateWriteErrors(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := testutil.Check(filepath.Join(blocker, "child.golden"), []byte("got\n"), true); err == nil {
		t.Fatal("mkdir through a file succeeded")
	}
	if err := testutil.Check(dir, []byte("got\n"), true); err == nil {
		t.Fatal("write to a directory succeeded")
	}
}

func TestGoldenMismatchFails(t *testing.T) {
	if os.Getenv("TESTUTIL_GOLDEN_MISMATCH") == "1" {
		testutil.Golden(t, os.Getenv("TESTUTIL_GOLDEN_PATH"), []byte("got\n"))
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.golden")
	if err := os.WriteFile(path, []byte("want\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestGoldenMismatchFails$")
	cmd.Env = append(os.Environ(), "TESTUTIL_GOLDEN_MISMATCH=1", "TESTUTIL_GOLDEN_PATH="+path)
	if dir := os.Getenv("GOCOVERDIR"); dir != "" {
		cmd.Env = append(cmd.Env, "GOCOVERDIR="+dir)
	}
	if err := cmd.Run(); err == nil {
		t.Fatal("mismatch helper succeeded")
	}
}
