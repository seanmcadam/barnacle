// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"fmt"

	"github.com/seanmcadam/barnacle/internal/storage"
)

// ensureSchema reads the schema-version marker before any other key is
// interpreted as the IP-keyed layout. write is false for a read-only open.
func (d *DB) ensureSchema(dir string, write bool) error {
	val, err := d.get(metaKey(metaSchema))
	if err != nil {
		return err
	}
	if val != nil {
		got := string(val)
		if got != storage.SchemaVersion {
			return fmt.Errorf("storage: %s: schema %q is incompatible with %q", dir, got, storage.SchemaVersion)
		}
		return nil
	}
	empty, err := d.empty()
	if err != nil {
		return err
	}
	if !empty || !write {
		return fmt.Errorf("storage: %s: missing schema marker; refusing to open a pre-v0.3.0 data directory", dir)
	}
	return d.writeSchema()
}

func (d *DB) writeSchema() error {
	b := d.pdb.NewBatch()
	if err := b.Set(metaKey(metaSchema), []byte(storage.SchemaVersion), nil); err != nil {
		_ = b.Close()
		return err
	}
	return d.apply(b, true)
}

func (d *DB) empty() (bool, error) {
	iter, err := d.pdb.NewIter(nil)
	if err != nil {
		return false, fmt.Errorf("storage: iter: %w", err)
	}
	defer func() { _ = iter.Close() }()
	has := iter.First()
	if err := iter.Error(); err != nil {
		return false, fmt.Errorf("storage: iter: %w", err)
	}
	return !has, nil
}

// SchemaVersion is the marker written when this store was created.
func (d *DB) SchemaVersion(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := d.usable(); err != nil {
		return "", err
	}
	val, err := d.get(metaKey(metaSchema))
	if err != nil {
		return "", err
	}
	if val == nil {
		return "", errCorrupt
	}
	return string(val), nil
}
