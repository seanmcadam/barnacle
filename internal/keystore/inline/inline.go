// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package inline stores SSH private keys in the config JSON.
//
// It refuses to open unless the config mode is inline and the
// acknowledgement flag is set. The caller saves the config after Put.
package inline

import (
	"errors"
	"sync"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
)

// ErrAckRequired is returned when inline mode is not acknowledged.
var ErrAckRequired = errors.New("inline: acknowledgement is required")

// Inline is a KeyStore backed by config key fields.
type Inline struct {
	mu  sync.Mutex
	cfg *config.Config
}

var _ keystore.KeyStore = (*Inline)(nil)

// Open returns a store that reads and writes cfg.
// cfg must already be inline mode with InlineAck set.
func Open(cfg *config.Config) (*Inline, error) {
	if cfg == nil {
		return nil, errors.New("inline: nil config")
	}
	if cfg.KeyStore.Mode != config.ModeInline {
		return nil, errors.New("inline: config mode is not inline")
	}
	if !cfg.KeyStore.InlineAck {
		return nil, ErrAckRequired
	}
	return &Inline{cfg: cfg}, nil
}

// Put stores the private key in the config field for id.
func (s *Inline) Put(id string, privateKey []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enabled(); err != nil {
		return err
	}
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	if err := keystore.ValidatePrivate(privateKey); err != nil {
		return err
	}
	text := string(privateKey)
	for i := range s.cfg.KeyStore.Keys {
		if s.cfg.KeyStore.Keys[i].ID == id {
			s.cfg.KeyStore.Keys[i].PrivateKey = text
			return nil
		}
	}
	s.cfg.KeyStore.Keys = append(s.cfg.KeyStore.Keys, config.KeyRef{
		ID:         id,
		PrivateKey: text,
	})
	return nil
}

// Get returns the private key stored for id.
func (s *Inline) Get(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enabled(); err != nil {
		return nil, err
	}
	if err := config.ValidKeyID(id); err != nil {
		return nil, err
	}
	for _, key := range s.cfg.KeyStore.Keys {
		if key.ID == id && key.PrivateKey != "" {
			return []byte(key.PrivateKey), nil
		}
	}
	return nil, keystore.ErrNotFound
}

// Delete removes id from the config.
func (s *Inline) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enabled(); err != nil {
		return err
	}
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	out := make([]config.KeyRef, 0, len(s.cfg.KeyStore.Keys))
	found := false
	for _, key := range s.cfg.KeyStore.Keys {
		if key.ID == id {
			found = true
			continue
		}
		out = append(out, key)
	}
	if !found {
		return keystore.ErrNotFound
	}
	s.cfg.KeyStore.Keys = out
	return nil
}

// List returns key ids in config order.
func (s *Inline) List() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enabled(); err != nil {
		return nil, err
	}
	ids := make([]string, len(s.cfg.KeyStore.Keys))
	for i, key := range s.cfg.KeyStore.Keys {
		ids[i] = key.ID
	}
	return ids, nil
}

func (s *Inline) enabled() error {
	if s.cfg.KeyStore.Mode != config.ModeInline {
		return errors.New("inline: config mode is not inline")
	}
	if !s.cfg.KeyStore.InlineAck {
		return ErrAckRequired
	}
	return nil
}
