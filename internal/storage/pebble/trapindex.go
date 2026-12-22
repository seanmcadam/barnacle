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

// trapIndexDeleteBatch is how many expired trap-index keys one delete
// pass holds. The index sorts by source, so retention cannot DeleteRange
// the whole prefix the way it removes the time-ordered trap keys.
const trapIndexDeleteBatch = 256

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

// ensureTrapIndex builds the source index for a store written before
// that index existed. The schema marker stays v0.3.0. A writable open
// of an earlier v0.3.0 development directory fills the index from the
// time-ordered traps and then writes the trapIndex marker. A store
// that already has the marker is left alone. Read-only open does not
// rebuild; dump still walks the time-ordered traps.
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
	var after []byte
	for {
		doomed, last, done, err := d.nextExpiredTrapIndex(h, after, trapIndexDeleteBatch)
		if err != nil {
			return err
		}
		if len(doomed) > 0 {
			b := d.pdb.NewBatch()
			for _, k := range doomed {
				if err := b.Delete(k, nil); err != nil {
					_ = b.Close()
					return err
				}
			}
			if err := d.apply(b, true); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
		after = last
	}
}

func (d *DB) nextExpiredTrapIndex(h int64, after []byte, limit int) ([][]byte, []byte, bool, error) {
	prefix := []byte{prefixTrapIdx}
	lower := prefix
	if len(after) > 0 {
		lower = prefixSuccessor(after)
		if lower == nil {
			return nil, nil, true, nil
		}
	}
	upper := prefixSuccessor(prefix)
	iter, err := d.pdb.NewIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = iter.Close() }()
	var doomed [][]byte
	var last []byte
	for valid := iter.First(); valid; valid = iter.Next() {
		last = append(last[:0], iter.Key()...)
		_, ts, _, err := parseTrapIndexKey(iter.Key())
		if err != nil {
			return nil, nil, false, err
		}
		if ts < h {
			doomed = append(doomed, append([]byte(nil), iter.Key()...))
			if len(doomed) == limit {
				if err := iter.Error(); err != nil {
					return nil, nil, false, err
				}
				return doomed, append([]byte(nil), last...), false, nil
			}
		}
	}
	if err := iter.Error(); err != nil {
		return nil, nil, false, err
	}
	return doomed, append([]byte(nil), last...), true, nil
}
