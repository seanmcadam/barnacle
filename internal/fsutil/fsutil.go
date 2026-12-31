// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fsutil writes a file by atomic replace.
//
// The sequence is temp file, chmod, write, fsync, rename, directory
// fsync, then chmod of the destination. Config files and key files use
// this path so 0600 and 0700 modes stay the same after a replace.
package fsutil

import (
	"os"
	"path/filepath"
)

// SyncFile and SyncDir make an atomic replace durable across power loss.
// SyncFile runs on the temporary file before it is closed and renamed.
// SyncDir runs on the parent directory after the rename. Tests replace
// them to record that order and to inject errors.
//
// chmodTemp and writeTemp are the temporary-file chmod and write. Tests
// replace them to inject errors that a newly created file owned by this
// process does not otherwise return.
var (
	SyncFile  = func(f *os.File) error { return f.Sync() }
	SyncDir   = fsyncDir
	chmodTemp = func(f *os.File, mode os.FileMode) error { return f.Chmod(mode) }
	writeTemp = func(f *os.File, data []byte) error {
		_, err := f.Write(data)
		return err
	}
)

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// WriteAtomic replaces path with data. prefix is the os.CreateTemp
// pattern, for example ".config-*.tmp". The destination mode is mode.
// A failure before rename removes the temporary file and leaves path
// unchanged.
func WriteAtomic(path string, data []byte, mode os.FileMode, prefix string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmpName)
		}
	}()
	if err := chmodTemp(tmp, mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := writeTemp(tmp, data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := SyncFile(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	if err := SyncDir(dir); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
