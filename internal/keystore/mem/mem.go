// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package mem is the in-memory KeyStore fake.
//
// It is not a config option. Tests use it where a directory is unnecessary.
package mem

import (
	"bytes"
	"sort"
	"sync"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
)

// Mem retains private keys in a map.
type Mem struct {
	mu   sync.Mutex
	keys map[string][]byte
}

var _ keystore.KeyStore = (*Mem)(nil)

// New returns an empty store.
func New() *Mem {
	return &Mem{keys: map[string][]byte{}}
}

// Put stores a copy of privateKey at id.
func (m *Mem) Put(id string, privateKey []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	if err := keystore.ValidatePrivate(privateKey); err != nil {
		return err
	}
	m.keys[id] = bytes.Clone(privateKey)
	return nil
}

// Get returns a copy of the private key for id.
func (m *Mem) Get(id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := config.ValidKeyID(id); err != nil {
		return nil, err
	}
	key, ok := m.keys[id]
	if !ok {
		return nil, keystore.ErrNotFound
	}
	return bytes.Clone(key), nil
}

// Delete removes id.
func (m *Mem) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	if _, ok := m.keys[id]; !ok {
		return keystore.ErrNotFound
	}
	delete(m.keys, id)
	return nil
}

// List returns the ids in sorted order.
func (m *Mem) List() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.keys))
	for id := range m.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}
