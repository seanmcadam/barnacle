// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package pebble is the on-disk Store. It also opens Pebble on a caller
// supplied filesystem, which is how the ephemeral backend uses vfs.NewMem.
//
// Pebble is BSD-3-Clause. Linking it does not change Barnacle's
// GPL-2.0-only license (ADR 0002).
package pebble

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/storage"
)

// errClosed is returned when a method is called after Close.
var errClosed = errors.New("storage: closed")

// errCorrupt is returned when a key or value cannot be decoded.
var errCorrupt = errors.New("storage: corrupt data")

// DB is a Pebble-backed Store. Open is on disk. OpenFS takes the
// filesystem, which is vfs.NewMem for ephemeral storage.
type DB struct {
	mu  sync.Mutex
	pdb *pebble.DB

	// Test hooks. Production leaves these nil. Pebble panics if Get or
	// NewIter runs after the underlying DB is closed, and a corrupt SST
	// races with Pebble's background table-stats collector, so these
	// hooks are the way tests force read, iterator, and commit errors.
	getErr     error
	iterErr    error
	commitErr  error
	commitHook func(sync bool)
}

var _ storage.Store = (*DB)(nil)

// Open creates or reopens the on-disk store at dir. A missing directory
// is created. An empty directory becomes a new IP-keyed database and
// writes the schema-version marker. A directory with no marker, or with
// a different marker, is refused.
func Open(dir string) (*DB, error) {
	if dir == "" {
		return nil, errors.New("storage: path is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	return OpenFS(vfs.Default, dir)
}

// OpenReadOnly reopens an existing on-disk store at dir.
// A missing directory is an error. The open does not create files.
func OpenReadOnly(dir string) (*DB, error) {
	if dir == "" {
		return nil, errors.New("storage: path is empty")
	}
	opts := options(vfs.Default)
	opts.ReadOnly = true
	pdb, err := pebble.Open(dir, opts)
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", dir, err)
	}
	db := &DB{pdb: pdb}
	if err := db.ensureSchema(dir, false); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// OpenFS creates or reopens a store on fs at dir. dir is a path on fs,
// not necessarily on the host. The caller owns fs.
func OpenFS(fs vfs.FS, dir string) (*DB, error) {
	if fs == nil {
		return nil, errors.New("storage: filesystem is nil")
	}
	if dir == "" {
		return nil, errors.New("storage: path is empty")
	}
	pdb, err := pebble.Open(dir, options(fs))
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", dir, err)
	}
	db := &DB{pdb: pdb}
	if err := db.ensureSchema(dir, true); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := db.ensureTrapIndex(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// options is sized for a Raspberry Pi, not a server. The block cache and
// memtable stay at a few megabytes. Compactions run one at a time.
// Pebble's default free-space target is 16 GiB, which would treat a small
// SD card as permanently out of space and rush deletions; 64 MiB does not.
func options(fs vfs.FS) *pebble.Options {
	return &pebble.Options{
		FS:                      fs,
		Logger:                  quietLogger{},
		CacheSize:               8 << 20,
		MemTableSize:            4 << 20,
		MaxOpenFiles:            256,
		FreeSpaceThresholdBytes: 64 << 20,
		CompactionConcurrencyRange: func() (int, int) {
			return 1, 1
		},
	}
}

type quietLogger struct{}

func (quietLogger) Infof(string, ...any) {}

func (quietLogger) Errorf(format string, args ...any) {
	log.Printf("pebble: "+format, args...)
}

func (quietLogger) Fatalf(format string, args ...any) {
	log.Fatalf("pebble: "+format, args...)
}

// Close releases the database. A second call does nothing.
func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pdb == nil {
		return nil
	}
	err := d.pdb.Close()
	d.pdb = nil
	if err != nil {
		return fmt.Errorf("storage: close: %w", err)
	}
	return nil
}

func (d *DB) usable() error {
	if d.pdb == nil {
		return errClosed
	}
	return nil
}

func (d *DB) pebbleGet(key []byte) ([]byte, io.Closer, error) {
	if d.getErr != nil {
		return nil, nil, d.getErr
	}
	return d.pdb.Get(key)
}

func (d *DB) pebbleIter(opts *pebble.IterOptions) (*pebble.Iterator, error) {
	if d.iterErr != nil {
		return nil, d.iterErr
	}
	return d.pdb.NewIter(opts)
}

func (d *DB) pebbleCommit(b *pebble.Batch, opt *pebble.WriteOptions) error {
	if d.commitErr != nil {
		return d.commitErr
	}
	return b.Commit(opt)
}

func (d *DB) get(key []byte) ([]byte, error) {
	v, closer, err := d.pebbleGet(key)
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: read: %w", err)
	}
	out := append([]byte(nil), v...)
	if err := closer.Close(); err != nil {
		return nil, fmt.Errorf("storage: read: %w", err)
	}
	return out, nil
}

func (d *DB) forEach(lower, upper []byte, fn func(k, v []byte) error) (err error) {
	iter, err := d.pebbleIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return fmt.Errorf("storage: iter: %w", err)
	}
	defer func() {
		cerr := iter.Close()
		if err == nil && cerr != nil {
			err = fmt.Errorf("storage: iter: %w", cerr)
		}
	}()
	for valid := iter.First(); valid; valid = iter.Next() {
		if err = fn(iter.Key(), iter.Value()); err != nil {
			return err
		}
	}
	if err = iter.Error(); err != nil {
		return fmt.Errorf("storage: iter: %w", err)
	}
	return nil
}

func (d *DB) apply(b *pebble.Batch, sync bool) (err error) {
	defer func() {
		cerr := b.Close()
		if err == nil && cerr != nil {
			err = fmt.Errorf("storage: commit: %w", cerr)
		}
	}()
	if b.Empty() {
		return nil
	}
	opt := pebble.NoSync
	if sync {
		opt = pebble.Sync
	}
	if err = d.pebbleCommit(b, opt); err != nil {
		return fmt.Errorf("storage: commit: %w", err)
	}
	if d.commitHook != nil {
		d.commitHook(sync)
	}
	return nil
}

func (d *DB) readCounter(name string) (uint64, error) {
	val, err := d.get(metaKey(name))
	if err != nil || val == nil {
		return 0, err
	}
	return decodeU64(val)
}

func (d *DB) allocSeq(b *pebble.Batch, name string, n int) (uint64, error) {
	cur, err := d.readCounter(name)
	if err != nil {
		return 0, err
	}
	if err := b.Set(metaKey(name), encodeU64(cur+uint64(n)), nil); err != nil {
		return 0, err
	}
	return cur + 1, nil
}
