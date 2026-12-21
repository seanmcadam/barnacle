// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package keystore_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
)

func TestNormalExport(t *testing.T) {
	t.Run("a normal export contains no private key bytes", func(t *testing.T) {
		mat := generate(t)
		store := mem.New()
		if err := store.Put("edge", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}

		got, err := keystore.Export(cfg, store, "")
		if err != nil {
			t.Fatal(err)
		}
		if got.WarnInline {
			t.Fatal("normal export set the inline warning")
		}
		want, err := config.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Document, want) {
			t.Fatalf("download buffer =\n%s\nwant\n%s", got.Document, want)
		}
		assertPretty(t, got.Document)
		assertNoPrivateKey(t, got.Document, mat.PrivatePEM)
	})
}

func TestIncludeKeys(t *testing.T) {
	t.Run("include-keys export restores only with the right passphrase", func(t *testing.T) {
		mat := generate(t)
		dir := t.TempDir()
		store, err := fs.Open(filepath.Join(dir, "keys"))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put("edge", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}

		exp, err := keystore.Export(cfg, store, "correct horse")
		if err != nil {
			t.Fatal(err)
		}
		if exp.WarnInline {
			t.Fatal("encrypted export set the inline warning")
		}
		assertPretty(t, exp.Document)
		assertNoPrivateKey(t, exp.Document, mat.PrivatePEM)
		if !bytes.Contains(exp.Document, []byte(`"kdf": "argon2id"`)) {
			t.Fatalf("document has no argon2id envelope:\n%s", exp.Document)
		}

		again, err := config.UnmarshalBundle(exp.Document)
		if err != nil {
			t.Fatal(err)
		}
		round, err := config.MarshalBundle(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(exp.Document, round) {
			t.Fatalf("download buffer did not round-trip\n%s\n%s", exp.Document, round)
		}

		restoredDir := filepath.Join(dir, "restored")
		restored, err := fs.Open(restoredDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := keystore.Restore(exp.Document, "correct horse", restored); err != nil {
			t.Fatal(err)
		}
		got, err := restored.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, mat.PrivatePEM) {
			t.Fatal("restored private key bytes differ")
		}
		info, err := os.Stat(filepath.Join(restoredDir, "edge"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("restored file mode %o", info.Mode().Perm())
		}

		if err := keystore.Restore(exp.Document, "wrong", restored); err == nil {
			t.Fatal("wrong passphrase was accepted")
		}
		ids, err := restored.List()
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) != 1 || ids[0] != "edge" {
			t.Fatalf("ids after wrong passphrase = %v", ids)
		}
		still, err := restored.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(still, mat.PrivatePEM) {
			t.Fatal("wrong passphrase changed the stored key")
		}
	})
}

func TestRestoreRollsBackOnPutFailure(t *testing.T) {
	t.Run("a later Put failure leaves every previous key in place", func(t *testing.T) {
		first, err := keystore.Generate("edge")
		if err != nil {
			t.Fatal(err)
		}
		second, err := keystore.Generate("core")
		if err != nil {
			t.Fatal(err)
		}
		src := mem.New()
		if err := src.Put("edge", first.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		if err := src.Put("core", second.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}, {ID: "core"}}
		exp, err := keystore.Export(cfg, src, "correct horse")
		if err != nil {
			t.Fatal(err)
		}

		keptEdge, err := keystore.Generate("kept-edge")
		if err != nil {
			t.Fatal(err)
		}
		keptCore, err := keystore.Generate("kept-core")
		if err != nil {
			t.Fatal(err)
		}
		inner := mem.New()
		if err := inner.Put("edge", keptEdge.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		if err := inner.Put("core", keptCore.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		dest := &failPut{KeyStore: inner, id: "core", err: errors.New("keystore: disk full")}
		if err := keystore.Restore(exp.Document, "correct horse", dest); err == nil {
			t.Fatal("restore succeeded")
		}
		gotEdge, err := inner.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotEdge, keptEdge.PrivatePEM) {
			t.Fatal("first key was overwritten")
		}
		gotCore, err := inner.Get("core")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotCore, keptCore.PrivatePEM) {
			t.Fatal("second key changed")
		}
	})
}

type failPut struct {
	keystore.KeyStore
	id  string
	err error
}

func (s *failPut) Put(id string, privateKey []byte) error {
	if id == s.id {
		return s.err
	}
	return s.KeyStore.Put(id, privateKey)
}

func TestWrongPassphraseWritesNoFiles(t *testing.T) {
	t.Run("wrong passphrase writes no key files", func(t *testing.T) {
		mat := generate(t)
		src, err := fs.Open(filepath.Join(t.TempDir(), "src"))
		if err != nil {
			t.Fatal(err)
		}
		if err := src.Put("edge", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
		exp, err := keystore.Export(cfg, src, "correct horse")
		if err != nil {
			t.Fatal(err)
		}

		dir := filepath.Join(t.TempDir(), "keys")
		dest, err := fs.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := dest.Put("kept", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		before := dirEntries(t, dir)

		err = keystore.Restore(exp.Document, "nope", dest)
		if err == nil {
			t.Fatal("wrong passphrase was accepted")
		}
		after := dirEntries(t, dir)
		if strings.Join(before, ",") != strings.Join(after, ",") {
			t.Fatalf("files before %v after %v", before, after)
		}
		kept, err := dest.Get("kept")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(kept, mat.PrivatePEM) {
			t.Fatal("existing key changed")
		}
		if _, err := dest.Get("edge"); !errors.Is(err, keystore.ErrNotFound) {
			t.Fatalf("Get(edge) = %v", err)
		}
	})
}

func TestInlineExportFlag(t *testing.T) {
	t.Run("inline export is flagged so the download warning can be shown", func(t *testing.T) {
		mat := generate(t)
		cfg := config.Default()
		cfg.KeyStore.Mode = config.ModeInline
		cfg.KeyStore.InlineAck = true
		cfg.KeyStore.Keys = []config.KeyRef{{
			ID:         "edge",
			PrivateKey: string(mat.PrivatePEM),
		}}
		got, err := keystore.Export(cfg, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if !got.WarnInline {
			t.Fatal("inline export was not flagged")
		}
		assertPretty(t, got.Document)
		if !bytes.Contains(got.Document, []byte("PRIVATE KEY")) {
			t.Fatal("inline export did not contain the private key")
		}
		want, err := config.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Document, want) {
			t.Fatal("inline download buffer differs from Marshal")
		}
	})
}

func TestNoMetricStoreParameter(t *testing.T) {
	roots := []string{".", "fs", "mem"}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte("internal/storage")) {
				t.Fatalf("%s references metric storage", filepath.Join(root, name))
			}
		}
	}
}

func generate(t *testing.T) keystore.Material {
	t.Helper()
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	return mat
}

func assertNoPrivateKey(t *testing.T, doc, pemBytes []byte) {
	t.Helper()
	if bytes.Contains(doc, []byte("PRIVATE KEY")) {
		t.Fatal("export contains a private key header")
	}
	for _, line := range bytes.Split(pemBytes, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) < 16 || bytes.HasPrefix(line, []byte("-----")) {
			continue
		}
		if bytes.Contains(doc, line) {
			t.Fatal("export contains private key material")
		}
	}
}

func assertPretty(t *testing.T, data []byte) {
	t.Helper()
	if !bytes.HasSuffix(data, []byte("}\n")) || bytes.HasSuffix(data, []byte("\n\n")) {
		t.Fatalf("not a single trailing newline: %q", data[len(data)-min(8, len(data)):])
	}
	if bytes.Contains(data, []byte("\t")) {
		t.Fatal("tab in download")
	}
	if !bytes.Contains(data, []byte("\n  \"")) {
		t.Fatal("missing two-space indent")
	}
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names
}
