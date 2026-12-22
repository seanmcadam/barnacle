// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"errors"
	"fmt"
	"log"
	"path/filepath"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
	gossh "golang.org/x/crypto/ssh"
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
	slots := ssh.NewSlots()
	for _, target := range cfg.Targets {
		if target.SSH == nil {
			continue
		}
		pem, err := privatePEM(cfg, ks, target.SSH.KeyID)
		var signer gossh.Signer
		if err == nil {
			signer, err = gossh.ParsePrivateKey(pem)
			if err != nil {
				return nil, nil, fmt.Errorf("ssh key %s: %w", target.SSH.KeyID, err)
			}
		} else if !errors.Is(err, keystore.ErrNotFound) {
			return nil, nil, err
		} else if logger != nil {
			logger.Printf("ssh key %s not loaded", target.SSH.KeyID)
		}
		slots.Put(ssh.Slot{
			Target: target.ScheduleName(),
			KeyID:  target.SSH.KeyID,
			Signer: signer,
			Pinned: target.SSH.HostKey,
		})
	}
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
