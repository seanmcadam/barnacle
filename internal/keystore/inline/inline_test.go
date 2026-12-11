// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package inline_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/inline"
)

func TestAckRequired(t *testing.T) {
	t.Run("inline without the acknowledgement flag is rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.KeyStore.Mode = config.ModeInline
		cfg.KeyStore.InlineAck = false
		if _, err := inline.Open(&cfg); !errors.Is(err, inline.ErrAckRequired) {
			t.Fatalf("Open = %v", err)
		}
		cfg.KeyStore.InlineAck = true
		store, err := inline.Open(&cfg)
		if err != nil {
			t.Fatal(err)
		}
		cfg.KeyStore.InlineAck = false
		mat, err := keystore.Generate("edge")
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put("edge", mat.PrivatePEM); !errors.Is(err, inline.ErrAckRequired) {
			t.Fatalf("Put = %v", err)
		}
		if len(cfg.KeyStore.Keys) != 0 {
			t.Fatalf("keys were stored without acknowledgement: %+v", cfg.KeyStore.Keys)
		}
	})
}

func TestPutUpdatesConfigField(t *testing.T) {
	cfg := config.Default()
	cfg.KeyStore.Mode = config.ModeInline
	cfg.KeyStore.InlineAck = true
	store, err := inline.Open(&cfg)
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
	if len(cfg.KeyStore.Keys) != 1 || cfg.KeyStore.Keys[0].ID != "edge" {
		t.Fatalf("keys = %+v", cfg.KeyStore.Keys)
	}
	if cfg.KeyStore.Keys[0].PrivateKey != string(mat.PrivatePEM) {
		t.Fatal("private key was not stored in the config field")
	}
	got, err := store.Get("edge")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, mat.PrivatePEM) {
		t.Fatal("Get changed the private key")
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
	if _, err := inline.Open(nil); err == nil {
		t.Fatal("nil config was accepted")
	}
	plain := config.Default()
	if _, err := inline.Open(&plain); err == nil {
		t.Fatal("keystore mode was accepted")
	}
}
