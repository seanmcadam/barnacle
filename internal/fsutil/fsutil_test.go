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

func TestWriteAtomicFSErrors(t *testing.T) {
	prevFile, prevDir := SyncFile, SyncDir
	prevChmod, prevWrite := chmodTemp, writeTemp
	t.Cleanup(func() {
		SyncFile, SyncDir = prevFile, prevDir
		chmodTemp, writeTemp = prevChmod, prevWrite
	})

	t.Run("missing directory", func(t *testing.T) {
		dir := t.TempDir()
		err := WriteAtomic(filepath.Join(dir, "missing", "file"), []byte("x"), 0o600, ".tmp-*")
		if err == nil {
			t.Fatal("missing directory accepted")
		}
	})

	t.Run("chmod error leaves the previous file", func(t *testing.T) {
		chmodTemp, writeTemp = prevChmod, prevWrite
		SyncFile, SyncDir = prevFile, prevDir
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		old := []byte("keep\n")
		if err := os.WriteFile(path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		chmodFailed := errors.New("chmod failed")
		chmodTemp = func(*os.File, os.FileMode) error { return chmodFailed }
		err := WriteAtomic(path, []byte("next\n"), 0o600, ".config-*.tmp")
		if !errors.Is(err, chmodFailed) {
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

	t.Run("write error leaves the previous file", func(t *testing.T) {
		chmodTemp, writeTemp = prevChmod, prevWrite
		SyncFile, SyncDir = prevFile, prevDir
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		old := []byte("keep\n")
		if err := os.WriteFile(path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		writeFailed := errors.New("write failed")
		writeTemp = func(*os.File, []byte) error { return writeFailed }
		err := WriteAtomic(path, []byte("next\n"), 0o600, ".config-*.tmp")
		if !errors.Is(err, writeFailed) {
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

	t.Run("close error leaves the previous file", func(t *testing.T) {
		chmodTemp, writeTemp = prevChmod, prevWrite
		SyncFile, SyncDir = prevFile, prevDir
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		old := []byte("keep\n")
		if err := os.WriteFile(path, old, 0o600); err != nil {
			t.Fatal(err)
		}
		SyncFile = func(f *os.File) error {
			return f.Close()
		}
		err := WriteAtomic(path, []byte("next\n"), 0o600, ".config-*.tmp")
		if err == nil {
			t.Fatal("close error not returned")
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

	t.Run("rename onto a directory leaves that directory", func(t *testing.T) {
		chmodTemp, writeTemp = prevChmod, prevWrite
		SyncFile, SyncDir = prevFile, prevDir
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		err := WriteAtomic(path, []byte("next\n"), 0o600, ".config-*.tmp")
		if err == nil {
			t.Fatal("rename onto a directory succeeded")
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			t.Fatal("directory was replaced")
		}
		assertNoTemps(t, dir, ".config-")
	})

	t.Run("final chmod error is returned", func(t *testing.T) {
		chmodTemp, writeTemp = prevChmod, prevWrite
		SyncFile, SyncDir = prevFile, prevDir
		dir := t.TempDir()
		path := filepath.Join(dir, "key")
		SyncDir = func(parent string) error {
			return os.Remove(filepath.Join(parent, "key"))
		}
		err := WriteAtomic(path, []byte("secret"), 0o600, ".tmp-*")
		if err == nil {
			t.Fatal("chmod error not returned")
		}
	})
}

func TestFsyncDirErrors(t *testing.T) {
	dir := t.TempDir()
	if err := fsyncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing directory synced")
	}
	if err := fsyncDir("/dev/null"); err == nil {
		t.Fatal("/dev/null synced")
	}
	if err := fsyncDir(dir); err != nil {
		t.Fatal(err)
	}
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
