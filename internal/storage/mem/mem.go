// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package mem is the ephemeral Store. It opens Pebble on vfs.NewMem, so
// the key layout cannot drift from the on-disk backend. A new Open has
// an empty filesystem. Closing the process drops every sample.
package mem

import (
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/pebble"
)

// openStore opens the in-memory Pebble database. Tests replace it to
// force the Open error return; vfs.NewMem does not fail that call.
var openStore = func() (storage.Store, error) {
	return pebble.OpenFS(vfs.NewMem(), "barnacle")
}

// Open returns an empty in-memory store. The new database writes the
// IP-keyed schema-version marker.
func Open() (storage.Store, error) {
	db, err := openStore()
	if err != nil {
		return nil, err
	}
	return db, nil
}
