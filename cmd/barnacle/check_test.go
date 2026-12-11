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

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestCheckPrintsCanonicalJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := []byte("{\"storagePath\":\"/data\",\"targets\":[{\"name\":\"gateway\",\"address\":\"192.0.2.1\"}]}\n")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	wantCfg, err := config.Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	want, err := config.Marshal(wantCfg)
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"check", "--print", path})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr %q", stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Fatalf("stdout\n%s\nwant\n%s", stdout.String(), want)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("check --print rewrote the file")
	}

	stdout.Reset()
	code = run(&stdout, &stderr, []string{"check", path, "--print"})
	if code != 0 {
		t.Fatalf("flag after path: code %d, stderr %q", code, stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Fatalf("second print\n%s", stdout.String())
	}
}

func TestCheckOK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"check", path})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stdout.String() != "config ok\n" {
		t.Fatalf("stdout %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr %q", stderr.String())
	}
}

func TestCheckUsesEnvPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BARNACLE_CONFIG", path)
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"check"})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stdout.String() != "config ok\n" {
		t.Fatalf("stdout %q", stdout.String())
	}
}

func TestCheckRejectsInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := []byte("{\"clock\":\"99\"}\n")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"check", "--print", path})
	if code != 1 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "clock") {
		t.Fatalf("stderr %q", stderr.String())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("check rewrote an invalid file")
	}
}

func TestCheckMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"check", path})
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "missing.json") {
		t.Fatalf("stderr %q", stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("check created a missing file")
	}
}

func TestCheckDoesNotOpenStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	store := filepath.Join(dir, "metrics")
	body := "{\"storagePath\":\"" + store + "\"}\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"check", path})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if _, err := os.Stat(store); !os.IsNotExist(err) {
		t.Fatal("check created the metric store")
	}
}

func TestCheckUsage(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"check", "--help"}, 0},
		{[]string{"check", "--bogus"}, 2},
		{[]string{"check", "a", "b"}, 2},
		{[]string{"nope"}, 2},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(&stdout, &stderr, tc.args)
			if code != tc.code {
				t.Fatalf("code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
			}
			text := stdout.String() + stderr.String()
			if !strings.Contains(text, "usage") && !strings.Contains(text, "check") {
				t.Fatalf("output %q", text)
			}
			if tc.args[0] == "nope" && !strings.Contains(stderr.String(), "check") {
				t.Fatalf("stderr %q", stderr.String())
			}
		})
	}
}
