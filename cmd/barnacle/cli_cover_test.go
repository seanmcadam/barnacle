// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIWriteErrorsAndCheckHelp(t *testing.T) {
	if code := run(failWriter{}, ioDiscard{}, []string{"version"}); code != 1 {
		t.Fatalf("version write code %d", code)
	}
	if code := run(ioDiscard{}, failWriter{}, []string{"nope"}); code != 1 {
		t.Fatalf("usage write code %d", code)
	}

	var stdout, stderr bytes.Buffer
	if code := run(&stdout, &stderr, []string{"check", "-h"}); code != 0 {
		t.Fatalf("check -h code %d stderr %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "usage: barnacle check") {
		t.Fatalf("help %q", stdout.String())
	}
	if code := checkConfig(failWriter{}, ioDiscard{}, []string{"--help"}); code != 1 {
		t.Fatalf("help write code %d", code)
	}
	if code := checkConfig(ioDiscard{}, failWriter{}, []string{"--bogus"}); code != 1 {
		t.Fatalf("flag write code %d", code)
	}
	if code := checkConfig(ioDiscard{}, failWriter{}, []string{"a", "b"}); code != 1 {
		t.Fatalf("usage write code %d", code)
	}

	path := filepath.Join(t.TempDir(), "missing.json")
	if code := checkConfig(ioDiscard{}, failWriter{}, []string{path}); code != 1 {
		t.Fatalf("missing write code %d", code)
	}

	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := checkConfig(ioDiscard{}, &stderr, []string{bad}); code != 1 {
		t.Fatalf("unmarshal code %d stderr %q", code, stderr.String())
	}
	if code := checkConfig(ioDiscard{}, failWriter{}, []string{bad}); code != 1 {
		t.Fatalf("unmarshal write code %d", code)
	}

	invalid := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalid, []byte("{\"clock\":\"99\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := checkConfig(ioDiscard{}, failWriter{}, []string{invalid}); code != 1 {
		t.Fatalf("validate write code %d", code)
	}

	ok := filepath.Join(t.TempDir(), "ok.json")
	if err := os.WriteFile(ok, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := checkConfig(failWriter{}, ioDiscard{}, []string{ok}); code != 1 {
		t.Fatalf("ok write code %d", code)
	}
	if code := checkConfig(failWriter{}, ioDiscard{}, []string{"--print", ok}); code != 1 {
		t.Fatalf("print write code %d", code)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
