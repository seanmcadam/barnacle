// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package testutil_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestGolden(t *testing.T) {
	t.Run("helper fails on a mismatch and does not rewrite the file unless -update is set", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "sample.golden")
		const original = "want\n"
		if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := testutil.Check(path, []byte(original), false); err != nil {
			t.Fatalf("matching golden returned %v", err)
		}
		assertFile(t, path, original)

		err := testutil.Check(path, []byte("got\n"), false)
		if err == nil {
			t.Fatal("mismatch did not fail")
		}
		assertFile(t, path, original)

		missing := filepath.Join(dir, "missing.golden")
		if err := testutil.Check(missing, []byte("created\n"), false); err == nil {
			t.Fatal("missing golden did not fail")
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatalf("missing golden was created without -update: %v", err)
		}

		if err := testutil.Check(path, []byte("got\n"), true); err != nil {
			t.Fatal(err)
		}
		assertFile(t, path, "got\n")

		if err := testutil.Check(missing, []byte("created\n"), true); err != nil {
			t.Fatal(err)
		}
		assertFile(t, missing, "created\n")
	})
}

func TestUpdateFlagDefaultsOff(t *testing.T) {
	f := flag.Lookup("update")
	if f == nil {
		t.Fatal("missing -update flag")
	}
	if f.DefValue != "false" {
		t.Fatalf("-update default = %s", f.DefValue)
	}
}

func TestReadInput(t *testing.T) {
	t.Run("header is not parser input", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fixture.input")
		const file = "# source: m0 fixture\nok\n"
		if err := os.WriteFile(path, []byte(file), 0o644); err != nil {
			t.Fatal(err)
		}
		source, body, err := testutil.ReadInput(path)
		if err != nil {
			t.Fatal(err)
		}
		if source != "m0 fixture" {
			t.Fatalf("source = %q", source)
		}
		if string(body) != "ok\n" {
			t.Fatalf("body = %q", body)
		}
	})

	cases := []struct {
		name string
		data string
	}{
		{name: "no newline", data: "# source: m0 fixture"},
		{name: "missing header", data: "ok\n"},
		{name: "empty source", data: "# source:\nok\n"},
		{name: "blank source", data: "# source:   \nok\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "bad.input")
			if err := os.WriteFile(path, []byte(tc.data), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := testutil.ReadInput(path); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestGoldenFixture(t *testing.T) {
	source, body, err := testutil.ReadInput(filepath.Join("testdata", "fixture.input"))
	if err != nil {
		t.Fatal(err)
	}
	if source != "m0 fixture" {
		t.Fatalf("source = %q", source)
	}
	if bytes.Contains(body, []byte("# source:")) {
		t.Fatal("source header was left in the parser input")
	}
	testutil.Golden(t, filepath.Join("testdata", "fixture.golden"), body)
}

func assertFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("file %s = %q, want %q", path, got, want)
	}
}
