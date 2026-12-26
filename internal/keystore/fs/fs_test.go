// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fs_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
)

func TestModes(t *testing.T) {
	t.Run("fs writes the key file mode 0600 and the directory mode 0700", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "keys")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		store, err := fs.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		mat, err := keystore.Generate("edge")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := store.Put("edge", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		fileInfo, err := os.Stat(filepath.Join(dir, "edge"))
		if err != nil {
			t.Fatal(err)
		}
		if fileInfo.Mode().Perm() != 0o600 {
			t.Fatalf("file mode %o", fileInfo.Mode().Perm())
		}
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("directory mode %o", dirInfo.Mode().Perm())
		}
		got, err := store.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, mat.PrivatePEM) {
			t.Fatal("round trip changed the private key")
		}

		reopened, err := fs.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		got, err = reopened.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, mat.PrivatePEM) {
			t.Fatal("reopen changed the private key")
		}
	})
}

func TestPutRejectsAndLeavesDirUntouched(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := fs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put("../edge", []byte("nope")); err == nil {
		t.Fatal("path id was accepted")
	}
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put("edge", []byte("not a key")); err == nil {
		t.Fatal("invalid key was stored")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("files = %d", len(entries))
	}
	outside := filepath.Join(filepath.Dir(dir), "edge")
	if _, err := os.Stat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat outside key dir: %v", err)
	}
	if err := store.Put("edge", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get("missing"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Get missing = %v", err)
	}
	ids, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "edge" {
		t.Fatalf("List() = %v", ids)
	}
	if err := store.Delete("edge"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get("edge"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Get after delete = %v", err)
	}
	if err := store.Delete("edge"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
}

func TestListSkipsInvalidKeyIDs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := fs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put("edge", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "not a valid id!"), []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "edge" {
		t.Fatalf("List() = %v", ids)
	}
	for _, id := range ids {
		if _, err := store.Get(id); err != nil {
			t.Fatalf("Get(%q) = %v", id, err)
		}
	}
}
