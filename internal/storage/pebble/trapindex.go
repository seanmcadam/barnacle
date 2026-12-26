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
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/seanmcadam/barnacle/internal/model"
)

// QueryTrapsBySource returns traps for one canonical source, newest first.
func (d *DB) QueryTrapsBySource(ctx context.Context, source string, start, end time.Time, limit int) ([]model.TrapEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	if !start.IsZero() && !end.IsZero() && !start.Before(end) {
		return nil, nil
	}
	source = canonicalIPOrKeep(source)
	lower, err := trapIndexPrefix(source)
	if err != nil {
		return nil, err
	}
	upper := prefixSuccessor(lower)
	if !start.IsZero() {
		lower, err = trapIndexKey(source, start.UnixNano(), 0)
		if err != nil {
			return nil, err
		}
	}
	if !end.IsZero() {
		upper, err = trapIndexKey(source, end.UnixNano(), 0)
		if err != nil {
			return nil, err
		}
	}
	iter, err := d.pdb.NewIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper})
	if err != nil {
		return nil, fmt.Errorf("storage: iter: %w", err)
	}
	defer func() { _ = iter.Close() }()
	var out []model.TrapEvent
	for valid := iter.Last(); valid; valid = iter.Prev() {
		_, ts, _, err := parseTrapIndexKey(iter.Key())
		if err != nil {
			return nil, err
		}
		trap, err := decodeTrap(iter.Value(), instant(ts))
		if err != nil {
			return nil, err
		}
		out = append(out, trap)
		if limit > 0 && len(out) == limit {
			break
		}
	}
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("storage: iter: %w", err)
	}
	return out, nil
}

// ensureTrapIndex builds the source index when the trapIndex marker is
// missing. The schema marker stays v0.3.0-checks. A writable open fills
// the index from the time-ordered traps and then writes the trapIndex
// marker. A store that already has the marker is left alone. Read-only
// open does not rebuild; dump still walks the time-ordered traps.
func (d *DB) ensureTrapIndex() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return err
	}
	val, err := d.get(metaKey(metaTrapIndex))
	if err != nil {
		return err
	}
	if val != nil {
		return nil
	}
	b := d.pdb.NewBatch()
	err = d.forEach([]byte{prefixTrap}, prefixSuccessor([]byte{prefixTrap}), func(k, v []byte) error {
		ts, seq, err := parseTimeSeq(prefixTrap, k)
		if err != nil {
			return err
		}
		trap, err := decodeTrap(v, instant(ts))
		if err != nil {
			return err
		}
		idx, err := trapIndexKey(canonicalIPOrKeep(trap.Source), ts, seq)
		if err != nil {
			return err
		}
		return b.Set(idx, append([]byte(nil), v...), nil)
	})
	if err != nil {
		_ = b.Close()
		return err
	}
	if err := b.Set(metaKey(metaTrapIndex), []byte("1"), nil); err != nil {
		_ = b.Close()
		return err
	}
	return d.apply(b, true)
}

func (d *DB) deleteTrapIndex(h int64) error {
	return d.deleteExpiredIndex(prefixTrapIdx, h, func(key []byte) (int64, error) {
		_, ts, _, err := parseTrapIndexKey(key)
		return ts, err
	})
}
