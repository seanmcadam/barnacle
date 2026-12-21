// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommitForceRollbackRestoresExistingGolden(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "loadavg-x.input")
	original := []byte("# source: seeded golden\noriginal loadavg\n")
	if err := os.WriteFile(seed, original, 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "proc-stat-x.input")
	if err := os.Mkdir(blocker, 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := commit([]pending{
		{path: seed, body: []byte("rewritten loadavg\n")},
		{path: blocker, body: []byte("rewritten stat\n")},
	}, "home PC, Debian 12", Options{}, true)
	if err == nil {
		t.Fatal("commit succeeded with a directory target")
	}

	got, err := os.ReadFile(seed)
	if err != nil {
		t.Fatalf("seeded golden missing after rollback: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("seeded golden = %q, want %q", got, original)
	}
	info, err := os.Stat(seed)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if _, err := os.Stat(blocker); err != nil {
		t.Fatalf("directory target was removed: %v", err)
	}
}

func TestCommitForceRollbackRemovesNewFiles(t *testing.T) {
	dir := t.TempDir()
	created := filepath.Join(dir, "loadavg-x.input")
	blocker := filepath.Join(dir, "proc-stat-x.input")
	if err := os.Mkdir(blocker, 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := commit([]pending{
		{path: created, body: []byte("new loadavg\n")},
		{path: blocker, body: []byte("new stat\n")},
	}, "home PC, Debian 12", Options{}, true)
	if err == nil {
		t.Fatal("commit succeeded with a directory target")
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("new file remained after rollback: %v", err)
	}
}

func TestCommitForceRollbackRestoresMultipleGoldens(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "loadavg-x.input")
	second := filepath.Join(dir, "meminfo-x.input")
	firstOrig := []byte("# source: first\nfirst body\n")
	secondOrig := []byte("# source: second\nsecond body\n")
	if err := os.WriteFile(first, firstOrig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, secondOrig, 0o644); err != nil {
		t.Fatal(err)
	}
	created := filepath.Join(dir, "netdev-x.input")
	blocker := filepath.Join(dir, "df-x.input")
	if err := os.Mkdir(blocker, 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := commit([]pending{
		{path: first, body: []byte("new first\n")},
		{path: second, body: []byte("new second\n")},
		{path: created, body: []byte("new netdev\n")},
		{path: blocker, body: []byte("new df\n")},
	}, "home PC, Debian 12", Options{}, true)
	if err == nil {
		t.Fatal("commit succeeded with a directory target")
	}

	got, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(firstOrig) {
		t.Fatalf("first = %q", got)
	}
	got, err = os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(secondOrig) {
		t.Fatalf("second = %q", got)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Fatalf("created file remained: %v", err)
	}
}

func TestCommitForceOverwriteSucceeds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "loadavg-x.input")
	if err := os.WriteFile(path, []byte("# source: old\nold body\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	written, err := commit([]pending{
		{path: path, body: []byte("new body\n")},
	}, "home PC, Debian 12", Options{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 1 || written[0] != path {
		t.Fatalf("written %v", written)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "new body") || strings.Contains(string(got), "old body") {
		t.Fatalf("body %q", got)
	}
}

func TestWriteProfileForceRollbackRestoresGolden(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "loadavg-x.input")
	original := []byte("# source: seeded\n0.10 0.10 0.10 1/10 1\n")
	if err := os.WriteFile(seed, original, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "proc-stat-x.input"), 0o755); err != nil {
		t.Fatal(err)
	}
	batch := []byte(strings.Join([]string{
		"---barnacle-loadavg---",
		"0.50 0.25 0.10 2/100 1234",
		"---barnacle-stat---",
		"cpu  1 2 3 4",
		"---barnacle-meminfo---",
		"MemTotal: 1024 kB",
		"---barnacle-netdev---",
		"lo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
		"---barnacle-df---",
		"Filesystem 1024-blocks Used Available Capacity Mounted on",
		"/dev/sda1 1000 100 800 12% /",
		"",
	}, "\n"))
	sample := Sample{
		Dir:     dir,
		Name:    "x",
		Source:  "home PC, Debian 12",
		Profile: "linux",
		Force:   true,
		Body:    batch,
	}
	if _, err := sample.WriteProfile(); err == nil {
		t.Fatal("profile write succeeded with a directory target")
	}
	got, err := os.ReadFile(seed)
	if err != nil {
		t.Fatalf("seeded golden missing after rollback: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("seeded golden = %q, want %q", got, original)
	}
}
