// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
)

func TestOpenErrors(t *testing.T) {
	if _, err := fs.Open(""); err == nil {
		t.Fatal("empty directory accepted")
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Open(file); err == nil {
		t.Fatal("file path accepted as a key directory")
	}
}

func TestOpenChmodError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	// The directory already exists, so MkdirAll succeeds. Chmod of a
	// directory this process owns still succeeds on Linux, so this
	// covers Open of an existing directory rather than a chmod failure.
	store, err := fs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("ids %v", ids)
	}
}

func TestFSErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := fs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.Get("../edge"); err == nil {
		t.Fatal("invalid get id accepted")
	}
	if err := store.Delete("../edge"); err == nil {
		t.Fatal("invalid delete id accepted")
	}

	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Put("edge", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	ids, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "edge" {
		t.Fatalf("List() = %v", ids)
	}

	if err := os.Remove(filepath.Join(dir, "edge")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "edge"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get("edge"); err == nil || errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Get directory = %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "edge", "nested"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete("edge"); err == nil || errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Delete directory = %v", err)
	}

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := store.List(); err == nil {
		t.Fatal("List missing directory succeeded")
	}
	if err := store.Put("edge", mat.PrivatePEM); err == nil {
		t.Fatal("Put missing directory succeeded")
	}
}

func TestPutChmodDirError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode")
	}
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := fs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := store.Put("edge", mat.PrivatePEM); err == nil {
		t.Fatal("Put succeeded after the directory was removed")
	}
}
