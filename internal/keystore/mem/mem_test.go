// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package mem_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
)

func TestMem(t *testing.T) {
	store := mem.New()
	var ks keystore.KeyStore = store
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Put("edge", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	mat.PrivatePEM[0] ^= 0xff
	got, err := ks.Get("edge")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, mat.PrivatePEM) {
		t.Fatal("store aliased the caller's buffer")
	}
	got[0] ^= 0xff
	again, err := ks.Get("edge")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, again) {
		t.Fatal("Get aliased the stored buffer")
	}
	ids, err := ks.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "edge" {
		t.Fatalf("List() = %v", ids)
	}
	if err := ks.Delete("edge"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Get("edge"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Get = %v", err)
	}
	if err := ks.Put("../x", again); err == nil {
		t.Fatal("bad id was accepted")
	}
	if err := ks.Put("edge", []byte("nope")); err == nil {
		t.Fatal("invalid key was accepted")
	}
}
