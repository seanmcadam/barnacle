// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package mem_test

import (
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
)

func TestMemMissingAndInvalidIDs(t *testing.T) {
	store := mem.New()
	if _, err := store.Get("missing"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Get missing = %v", err)
	}
	if err := store.Delete("missing"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("Delete missing = %v", err)
	}
	if _, err := store.Get("../x"); err == nil {
		t.Fatal("invalid Get id accepted")
	}
	if err := store.Delete("../x"); err == nil {
		t.Fatal("invalid Delete id accepted")
	}
	ids, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("List() = %v", ids)
	}
}
