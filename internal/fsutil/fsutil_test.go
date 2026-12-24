// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fsutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAtomicPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := WriteAtomic(path, []byte("one"), 0o600, ".tmp-*"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("two"), 0o600, ".tmp-*"); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("replace mode %o", info.Mode().Perm())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "two" {
		t.Fatalf("content %q", got)
	}
}

func TestWriteAtomicReplace(t *testing.T) {
	prevFile, prevDir := SyncFile, SyncDir
	t.Cleanup(func() { SyncFile, SyncDir = prevFile, prevDir })

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	old := []byte("old\n")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	want := []byte("new\n")
	var order []string
	SyncFile = func(f *os.File) error {
		order = append(order, "file")
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, old) {
			t.Fatal("file sync ran after the rename")
		}
		return prevFile(f)
	}
	SyncDir = func(parent string) error {
		order = append(order, "dir")
		if parent != dir {
			t.Fatalf("parent = %s", parent)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("directory sync ran before the new bytes were renamed into place")
		}
		return prevDir(parent)
	}
	if err := WriteAtomic(path, want, 0o600, ".config-*.tmp"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "file,dir" {
		t.Fatalf("sync order = %v", order)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("saved %q", got)
	}
	assertNoTemps(t, dir, ".config-")
}

func TestWriteAtomicCleanupOnFailure(t *testing.T) {
	prevFile, prevDir := SyncFile, SyncDir
	t.Cleanup(func() { SyncFile, SyncDir = prevFile, prevDir })

	t.Run("file sync error leaves the previous file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		old := []byte("keep\n")
		if err := os.WriteFile(path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		syncFailed := errors.New("file sync failed")
		SyncFile = func(*os.File) error { return syncFailed }
		SyncDir = func(string) error {
			t.Fatal("directory sync ran after a file sync error")
			return nil
		}
		err := WriteAtomic(path, []byte("next\n"), 0o600, ".config-*.tmp")
		if !errors.Is(err, syncFailed) {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, old) {
			t.Fatalf("file = %q", got)
		}
		assertNoTemps(t, dir, ".config-")
	})

	t.Run("directory sync error is returned", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		syncFailed := errors.New("dir sync failed")
		SyncFile = prevFile
		SyncDir = func(string) error { return syncFailed }
		want := []byte("secret")
		err := WriteAtomic(path, want, 0o600, ".tmp-*")
		if !errors.Is(err, syncFailed) {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("directory sync error dropped the renamed file")
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o", info.Mode().Perm())
		}
		assertNoTemps(t, dir, ".tmp-")
	})
}

func assertNoTemps(t *testing.T, dir, prefix string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			t.Fatalf("temp file %s", entry.Name())
		}
	}
}
