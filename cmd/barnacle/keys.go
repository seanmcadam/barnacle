// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"log"
	"path/filepath"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
)

// openRuntimeKeys opens the file keystore unless the config is inline.
// Every SSH target is registered, even when its private key file is not
// there yet, so a key generated from the web UI is used on the next poll.
func openRuntimeKeys(cfg config.Config, path string, logger *log.Logger) (keystore.KeyStore, *ssh.Slots, error) {
	var ks keystore.KeyStore
	if cfg.KeyStore.Mode != config.ModeInline {
		dir := filepath.Join(filepath.Dir(path), config.KeysDirName)
		store, err := fs.Open(dir)
		if err != nil {
			return nil, nil, err
		}
		ks = store
	}
	prepared, err := prepareSlots(cfg, ks, logger)
	if err != nil {
		return nil, nil, err
	}
	slots := ssh.NewSlots()
	publishSlots(slots, prepared)
	return ks, slots, nil
}

func privatePEM(cfg config.Config, ks keystore.KeyStore, id string) ([]byte, error) {
	if cfg.KeyStore.Mode == config.ModeInline {
		for _, key := range cfg.KeyStore.Keys {
			if key.ID == id && key.PrivateKey != "" {
				return []byte(key.PrivateKey), nil
			}
		}
		return nil, keystore.ErrNotFound
	}
	if ks == nil {
		return nil, keystore.ErrNotFound
	}
	return ks.Get(id)
}
