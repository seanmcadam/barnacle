// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/seanmcadam/barnacle/internal/config"
	"golang.org/x/crypto/argon2"
)

const (
	// Interactive argon2id parameters, recorded in the envelope so a later
	// change does not make old exports unreadable. Memory is kibibytes.
	sealTime    = 2
	sealMemory  = 19 * 1024
	sealThreads = 1
	sealKeyLen  = 32
	sealSaltLen = 16

	envelopeVersion = 1
	envelopeKDF     = "argon2id"
)

var envelopeAAD = []byte("barnacle-keystore-v1")

// marshalConfig, marshalBundle, marshalJSON, newAESCipher, and newGCM
// are the encode and cipher helpers Export and the envelope use. Tests
// replace them to force those error returns.
var (
	marshalConfig = config.Marshal
	marshalBundle = config.MarshalBundle
	marshalJSON   = json.Marshal
	newAESCipher  = aes.NewCipher
	newGCM        = cipher.NewGCM
)

// Download is one pretty-printed JSON download (requirement 4.5).
type Download struct {
	// Document is the download buffer, not a file path.
	Document []byte
	// WarnInline is true when Document contains an inline private key, so
	// the caller can show the download warning (requirement 5.5.3).
	WarnInline bool
}

type sealedKeys struct {
	Keys []sealedKey `json:"keys"`
}

type sealedKey struct {
	ID         string `json:"id"`
	PrivateKey string `json:"privateKey"`
}

// Export writes a pretty JSON download.
// An empty passphrase omits private keys that live in ks. A non-empty
// passphrase bundles those keys in one encrypted envelope. Inline private
// keys stay in the document and set WarnInline; they are not encrypted
// a second time.
func Export(cfg config.Config, ks KeyStore, passphrase string) (Download, error) {
	if err := cfg.Validate(); err != nil {
		return Download{}, err
	}
	if passphrase == "" {
		doc, err := marshalConfig(cfg)
		if err != nil {
			return Download{}, err
		}
		return Download{Document: doc, WarnInline: cfg.HasInlinePrivateKey()}, nil
	}
	if cfg.KeyStore.Mode == config.ModeInline || cfg.HasInlinePrivateKey() {
		return Download{}, errors.New("keystore: include-keys does not apply to inline private keys")
	}
	if ks == nil {
		return Download{}, errors.New("keystore: include-keys requires a key store")
	}
	env, err := seal(cfg, ks, passphrase)
	if err != nil {
		return Download{}, err
	}
	doc, err := marshalBundle(config.Bundle{Config: cfg, Keys: &env})
	if err != nil {
		return Download{}, err
	}
	return Download{Document: doc}, nil
}

// Restore decrypts an include-keys download and writes the private keys
// into ks. A wrong passphrase returns an error and does not call Put.
// The config document itself is not written; the caller saves that.
func Restore(doc []byte, passphrase string, ks KeyStore) error {
	if ks == nil {
		return errors.New("keystore: restore requires a key store")
	}
	if passphrase == "" {
		return errors.New("keystore: passphrase is required")
	}
	bundle, err := config.UnmarshalBundle(doc)
	if err != nil {
		return err
	}
	if bundle.Keys == nil {
		return errors.New("keystore: document has no encrypted keys")
	}
	plain, err := openEnvelope(*bundle.Keys, passphrase)
	if err != nil {
		return err
	}
	keys, err := decodeSealed(plain)
	if err != nil {
		return err
	}
	return putRestored(ks, keys)
}

type priorKey struct {
	id      string
	pem     []byte
	existed bool
}

// putRestored writes every key, and puts the previous bytes back if a
// later Put fails. A missing id is deleted on rollback.
func putRestored(ks KeyStore, keys []restoredKey) error {
	saved := make([]priorKey, 0, len(keys))
	for _, key := range keys {
		old, err := ks.Get(key.ID)
		switch {
		case err == nil:
			saved = append(saved, priorKey{id: key.ID, pem: old, existed: true})
		case errors.Is(err, ErrNotFound):
			saved = append(saved, priorKey{id: key.ID})
		default:
			_ = rollbackKeys(ks, saved)
			return err
		}
		if err := ks.Put(key.ID, key.pem); err != nil {
			_ = rollbackKeys(ks, saved)
			return err
		}
	}
	return nil
}

func rollbackKeys(ks KeyStore, saved []priorKey) error {
	var first error
	for i := len(saved) - 1; i >= 0; i-- {
		item := saved[i]
		var err error
		if item.existed {
			err = ks.Put(item.id, item.pem)
		} else {
			err = ks.Delete(item.id)
			if errors.Is(err, ErrNotFound) {
				err = nil
			}
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

type restoredKey struct {
	ID  string
	pem []byte
}

func seal(cfg config.Config, ks KeyStore, passphrase string) (config.Envelope, error) {
	sealed := sealedKeys{Keys: []sealedKey{}}
	for _, ref := range cfg.KeyStore.Keys {
		pemBytes, err := ks.Get(ref.ID)
		if err != nil {
			return config.Envelope{}, err
		}
		sealed.Keys = append(sealed.Keys, sealedKey{
			ID:         ref.ID,
			PrivateKey: base64.StdEncoding.EncodeToString(pemBytes),
		})
	}
	plain, err := marshalJSON(sealed)
	if err != nil {
		return config.Envelope{}, fmt.Errorf("keystore: %w", err)
	}
	salt := make([]byte, sealSaltLen)
	if _, err := io.ReadFull(randReader, salt); err != nil {
		return config.Envelope{}, fmt.Errorf("keystore: %w", err)
	}
	key := argon2.IDKey([]byte(passphrase), salt, sealTime, sealMemory, sealThreads, sealKeyLen)
	block, err := newAESCipher(key)
	if err != nil {
		return config.Envelope{}, fmt.Errorf("keystore: %w", err)
	}
	gcm, err := newGCM(block)
	if err != nil {
		return config.Envelope{}, fmt.Errorf("keystore: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(randReader, nonce); err != nil {
		return config.Envelope{}, fmt.Errorf("keystore: %w", err)
	}
	ciphertext := gcm.Seal(nil, nonce, plain, envelopeAAD)
	return config.Envelope{
		Version:    envelopeVersion,
		KDF:        envelopeKDF,
		Time:       sealTime,
		Memory:     sealMemory,
		Threads:    sealThreads,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

func openEnvelope(env config.Envelope, passphrase string) ([]byte, error) {
	if err := env.Validate(); err != nil {
		return nil, err
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, fmt.Errorf("keystore: salt: %w", err)
	}
	if len(salt) < 8 || len(salt) > 64 {
		return nil, errors.New("keystore: bad salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("keystore: nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("keystore: ciphertext: %w", err)
	}
	key := argon2.IDKey([]byte(passphrase), salt, env.Time, env.Memory, env.Threads, sealKeyLen)
	block, err := newAESCipher(key)
	if err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	gcm, err := newGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("keystore: bad nonce")
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, envelopeAAD)
	if err != nil {
		return nil, errors.New("keystore: wrong passphrase")
	}
	return plain, nil
}

func decodeSealed(plain []byte) ([]restoredKey, error) {
	var sealed sealedKeys
	if err := json.Unmarshal(plain, &sealed); err != nil {
		return nil, fmt.Errorf("keystore: sealed keys: %w", err)
	}
	out := make([]restoredKey, 0, len(sealed.Keys))
	seen := make(map[string]struct{}, len(sealed.Keys))
	for _, key := range sealed.Keys {
		if err := config.ValidKeyID(key.ID); err != nil {
			return nil, err
		}
		if _, ok := seen[key.ID]; ok {
			return nil, fmt.Errorf("keystore: duplicate key id %q", key.ID)
		}
		seen[key.ID] = struct{}{}
		pemBytes, err := base64.StdEncoding.DecodeString(key.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("keystore: key %s: %w", key.ID, err)
		}
		if err := ValidatePrivate(pemBytes); err != nil {
			return nil, err
		}
		out = append(out, restoredKey{ID: key.ID, pem: pemBytes})
	}
	return out, nil
}
