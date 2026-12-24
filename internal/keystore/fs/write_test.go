// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/fsutil"
	"github.com/seanmcadam/barnacle/internal/keystore"
)

func TestWriteFileSyncsBeforeAndAfterRename(t *testing.T) {
	prevFile, prevDir := fsutil.SyncFile, fsutil.SyncDir
	restore := func() { fsutil.SyncFile, fsutil.SyncDir = prevFile, prevDir }

	t.Run("syncs the temp file before rename and the directory after", func(t *testing.T) {
		t.Cleanup(restore)
		dir := t.TempDir()
		store, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		first, err := keystore.Generate("one")
		if err != nil {
			t.Fatal(err)
		}
		second, err := keystore.Generate("two")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put("edge", first.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "edge")
		var order []string
		fsutil.SyncFile = func(f *os.File) error {
			order = append(order, "file")
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, first.PrivatePEM) {
				t.Fatal("file sync ran after the rename")
			}
			return prevFile(f)
		}
		fsutil.SyncDir = func(parent string) error {
			order = append(order, "dir")
			if parent != dir {
				t.Fatalf("parent = %s", parent)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, second.PrivatePEM) {
				t.Fatal("directory sync ran before the new key was renamed into place")
			}
			return prevDir(parent)
		}
		if err := store.Put("edge", second.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		if strings.Join(order, ",") != "file,dir" {
			t.Fatalf("sync order = %v", order)
		}
		got, err := store.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, second.PrivatePEM) {
			t.Fatal("stored key mismatch")
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o", info.Mode().Perm())
		}
		assertNoKeyTemps(t, dir)
	})

	t.Run("file sync error leaves the previous key", func(t *testing.T) {
		t.Cleanup(restore)
		dir := t.TempDir()
		store, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		first, err := keystore.Generate("one")
		if err != nil {
			t.Fatal(err)
		}
		second, err := keystore.Generate("two")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put("edge", first.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		syncFailed := errors.New("file sync failed")
		fsutil.SyncFile = func(*os.File) error { return syncFailed }
		fsutil.SyncDir = func(string) error {
			t.Fatal("directory sync ran after a file sync error")
			return nil
		}
		err = store.Put("edge", second.PrivatePEM)
		if !errors.Is(err, syncFailed) {
			t.Fatal(err)
		}
		got, err := store.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, first.PrivatePEM) {
			t.Fatal("file sync error replaced the key")
		}
		assertNoKeyTemps(t, dir)
	})

	t.Run("directory sync error is returned", func(t *testing.T) {
		t.Cleanup(restore)
		dir := t.TempDir()
		store, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		first, err := keystore.Generate("one")
		if err != nil {
			t.Fatal(err)
		}
		syncFailed := errors.New("dir sync failed")
		fsutil.SyncFile = prevFile
		fsutil.SyncDir = func(string) error { return syncFailed }
		err = store.Put("edge", first.PrivatePEM)
		if !errors.Is(err, syncFailed) {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "edge"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, first.PrivatePEM) {
			t.Fatal("directory sync error dropped the renamed key")
		}
		assertNoKeyTemps(t, dir)
	})
}

func assertNoKeyTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			t.Fatalf("temp file %s", entry.Name())
		}
	}
}
