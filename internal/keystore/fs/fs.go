// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fs stores one OpenSSH private key per id under a directory.
//
// The directory mode is 0700 and each key file mode is 0600. The config
// stores the id, not the private key.
package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
)

// FS is the on-disk key store.
type FS struct {
	mu  sync.Mutex
	dir string
}

var _ keystore.KeyStore = (*FS)(nil)

// Open creates dir if needed and sets its mode to 0700.
func Open(dir string) (*FS, error) {
	if dir == "" {
		return nil, errors.New("keystore: empty key directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	return &FS{dir: dir}, nil
}

// Put writes the private key for id. The file mode is 0600.
func (s *FS) Put(id string, privateKey []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkKey(id, privateKey); err != nil {
		return err
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	if err := writeFile(filepath.Join(s.dir, id), privateKey, 0o600); err != nil {
		return fmt.Errorf("keystore: %w", err)
	}
	return nil
}

// Get reads the private key for id.
func (s *FS) Get(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := config.ValidKeyID(id); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.dir, id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, keystore.ErrNotFound
		}
		return nil, fmt.Errorf("keystore: %w", err)
	}
	return data, nil
}

// Delete removes the key file for id.
func (s *FS) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(s.dir, id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return keystore.ErrNotFound
		}
		return fmt.Errorf("keystore: %w", err)
	}
	return nil
}

// List returns the key ids in the directory, sorted.
func (s *FS) List() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		ids = append(ids, name)
	}
	sort.Strings(ids)
	return ids, nil
}

func checkKey(id string, privateKey []byte) error {
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	if err := keystore.ValidatePrivate(privateKey); err != nil {
		return err
	}
	return nil
}

// syncFile and syncDir make an atomic replace durable across power loss.
// syncFile runs on the temporary file before it is closed and renamed.
// syncDir runs on the parent directory after the rename. Tests replace
// them to record that order and to inject errors.
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	syncDir  = fsyncDir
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

func writeFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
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
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := syncFile(tmp); err != nil {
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
	if err := syncDir(dir); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}
