// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package keystore stores SSH ed25519 private keys outside metric storage.
//
// Keys are addressed by id. The config holds the id. None of these
// functions take a metric Store: private keys are not written there
// (requirement 5.5.3). fs and mem implement KeyStore. mem is a
// test fake and is not a config option.
package keystore

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrNotFound is returned when a key id is not in the store.
var ErrNotFound = errors.New("keystore: key not found")

// randReader is the entropy source for Generate and envelope salt/nonce.
// Tests replace it to force those error returns. Production leaves
// crypto/rand.Reader.
var randReader io.Reader = rand.Reader

// parseRawPrivateKey, marshalPrivateKey, and newSSHPublicKey are the
// ssh helpers Generate and parseRaw call. Tests replace them to force
// those error returns.
var (
	parseRawPrivateKey = ssh.ParseRawPrivateKey
	marshalPrivateKey  = ssh.MarshalPrivateKey
	newSSHPublicKey    = ssh.NewPublicKey
)

// KeyStore stores private keys by id.
// Implementations must not write keys to metric storage. The method set
// has no metric-store parameter.
type KeyStore interface {
	Put(id string, privateKey []byte) error
	Get(id string) ([]byte, error)
	Delete(id string) error
	List() ([]string, error)
}

// Material is a newly generated ed25519 keypair.
// Public is an authorized_keys line without a command= restriction.
// PrivatePEM is an unencrypted OpenSSH private key.
type Material struct {
	Public     string
	PrivatePEM []byte
}

// Generate returns a new ed25519 keypair.
// comment is appended to the public line and stored in the PEM. It must
// be a single line.
func Generate(comment string) (Material, error) {
	if strings.ContainsAny(comment, "\r\n") {
		return Material{}, errors.New("keystore: comment must be one line")
	}
	_, priv, err := ed25519.GenerateKey(randReader)
	if err != nil {
		return Material{}, fmt.Errorf("keystore: generate: %w", err)
	}
	block, err := marshalPrivateKey(priv, comment)
	if err != nil {
		return Material{}, fmt.Errorf("keystore: private key: %w", err)
	}
	public, err := publicLine(priv.Public())
	if err != nil {
		return Material{}, err
	}
	if comment != "" {
		public = strings.TrimRight(public, "\n") + " " + comment + "\n"
	}
	return Material{Public: public, PrivatePEM: pem.EncodeToMemory(block)}, nil
}

// PublicLine returns the authorized_keys line for an OpenSSH private key.
// The line has no comment and no command= restriction.
func PublicLine(privatePEM []byte) (string, error) {
	raw, err := parseRaw(privatePEM)
	if err != nil {
		return "", err
	}
	return publicLine(raw.Public())
}

// ValidatePrivate reports whether privatePEM is an unencrypted ed25519
// OpenSSH private key.
func ValidatePrivate(privatePEM []byte) error {
	_, err := parseRaw(privatePEM)
	return err
}

func parseRaw(privatePEM []byte) (ed25519.PrivateKey, error) {
	if len(privatePEM) == 0 {
		return nil, errors.New("keystore: empty private key")
	}
	raw, err := parseRawPrivateKey(privatePEM)
	if err != nil {
		return nil, fmt.Errorf("keystore: private key: %w", err)
	}
	switch key := raw.(type) {
	case ed25519.PrivateKey:
		return key, nil
	case *ed25519.PrivateKey:
		if key == nil {
			return nil, errors.New("keystore: nil private key")
		}
		return *key, nil
	default:
		return nil, fmt.Errorf("keystore: private key is %T, want ed25519", raw)
	}
}

func publicLine(pub crypto.PublicKey) (string, error) {
	sshPub, err := newSSHPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("keystore: public key: %w", err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub)), nil
}
