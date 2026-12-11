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

func TestCaptureSyslogFile(t *testing.T) {
	dir := t.TempDir()
	msg := filepath.Join(dir, "msg")
	if err := os.WriteFile(msg, []byte("<34>Oct 11 22:14:15 nas.lan su: hello 10.1.2.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "testdata")
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{
		"capture", "syslog",
		"--file", msg,
		"--name", "pi",
		"--source", "home NAS, Debian 12",
		"--dir", outDir,
	})
	if code != 0 {
		t.Fatalf("code %d stderr %s", code, stderr.String())
	}
	written := strings.TrimSpace(stdout.String())
	body, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(body, []byte("# source: home NAS, Debian 12\n")) {
		t.Fatalf("header %q", body)
	}
	if bytes.Contains(body, []byte("10.1.2.3")) || bytes.Contains(body, []byte("nas.lan")) {
		t.Fatalf("unsanitized %s", body)
	}
}

func TestCaptureRefusesSecret(t *testing.T) {
	dir := t.TempDir()
	msg := filepath.Join(dir, "msg")
	if err := os.WriteFile(msg, []byte("<34>Oct 11 22:14:15 host su: password=nope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "testdata")
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{
		"capture", "syslog",
		"--file", msg,
		"--name", "pi",
		"--source", "home NAS, Debian 12",
		"--dir", outDir,
	})
	if code == 0 {
		t.Fatal("secret was written")
	}
	if !strings.Contains(stderr.String(), "refused") {
		t.Fatalf("stderr %s", stderr.String())
	}
	entries, err := os.ReadDir(outDir)
	if err == nil && len(entries) != 0 {
		t.Fatalf("wrote %v", entries)
	}
}
