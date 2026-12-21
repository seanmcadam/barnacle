// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/seanmcadam/barnacle/internal/model"
)

const maxBlob = 8 << 20

func blobKey(target, kind string, ts int64) ([]byte, error) {
	buf, err := appendStr([]byte{prefixBlob}, target)
	if err != nil {
		return nil, err
	}
	buf, err = appendStr(buf, kind)
	if err != nil {
		return nil, err
	}
	return binary.BigEndian.AppendUint64(buf, orderedInt64(ts)), nil
}

func blobPrefix(target, kind string) ([]byte, error) {
	buf, err := appendStr([]byte{prefixBlob}, target)
	if err != nil {
		return nil, err
	}
	return appendStr(buf, kind)
}

func parseBlobKey(key []byte) (target, kind string, ts int64, err error) {
	if len(key) == 0 || key[0] != prefixBlob {
		return "", "", 0, errCorrupt
	}
	target, rest, err := readStr(key[1:])
	if err != nil {
		return "", "", 0, err
	}
	kind, rest, err = readStr(rest)
	if err != nil {
		return "", "", 0, err
	}
	if len(rest) != 8 {
		return "", "", 0, errCorrupt
	}
	return target, kind, unorderedInt64(binary.BigEndian.Uint64(rest)), nil
}

// PutBlob stores one payload. Time, target, and kind are required.
func (d *DB) PutBlob(ctx context.Context, blob model.Blob) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	if blob.Target == "" || blob.Kind == "" || blob.Time.IsZero() {
		return errors.New("storage: blob needs a target, kind, and time")
	}
	if len(blob.Data) > maxBlob {
		return errors.New("storage: blob is too large")
	}
	blob.Target = canonicalIPOrKeep(blob.Target)
	key, err := blobKey(blob.Target, blob.Kind, blob.Time.UnixNano())
	if err != nil {
		return err
	}
	b := d.pdb.NewBatch()
	if err := b.Set(key, blob.Data, nil); err != nil {
		_ = b.Close()
		return err
	}
	return d.apply(b, true)
}

// LatestBlob returns the newest payload for target and kind.
func (d *DB) LatestBlob(ctx context.Context, target, kind string) (model.Blob, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return model.Blob{}, false, err
	}
	if err := d.usable(); err != nil {
		return model.Blob{}, false, err
	}
	if target == "" || kind == "" {
		return model.Blob{}, false, errors.New("storage: blob needs a target and kind")
	}
	target = canonicalIPOrKeep(target)
	prefix, err := blobPrefix(target, kind)
	if err != nil {
		return model.Blob{}, false, err
	}
	upper := prefixSuccessor(prefix)
	iter, err := d.pdb.NewIter(&pebble.IterOptions{LowerBound: prefix, UpperBound: upper})
	if err != nil {
		return model.Blob{}, false, fmt.Errorf("storage: iter: %w", err)
	}
	defer func() { _ = iter.Close() }()
	if !iter.Last() {
		if err := iter.Error(); err != nil {
			return model.Blob{}, false, fmt.Errorf("storage: iter: %w", err)
		}
		return model.Blob{}, false, nil
	}
	_, _, ts, err := parseBlobKey(iter.Key())
	if err != nil {
		return model.Blob{}, false, err
	}
	data := append([]byte(nil), iter.Value()...)
	return model.Blob{
		Target: target,
		Kind:   kind,
		Time:   time.Unix(0, ts).UTC(),
		Data:   data,
	}, true, nil
}

func (d *DB) deleteBlobs(b *pebble.Batch, horizon int64) error {
	return d.forEach([]byte{prefixBlob}, prefixSuccessor([]byte{prefixBlob}), func(k, _ []byte) error {
		_, _, ts, err := parseBlobKey(k)
		if err != nil {
			return err
		}
		if ts < horizon {
			return b.Delete(k, nil)
		}
		return nil
	})
}
