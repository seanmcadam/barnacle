// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package keystore

import (
	"crypto"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"golang.org/x/crypto/ssh"
)

func TestEnvelopeAndGenerateHookErrors(t *testing.T) {
	mat, err := Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	store := mapStore{"edge": mat.PrivatePEM}
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}

	prevMarshal := marshalConfig
	prevBundle := marshalBundle
	prevJSON := marshalJSON
	prevAES := newAESCipher
	prevGCM := newGCM
	prevParse := parseRawPrivateKey
	prevSSH := marshalPrivateKey
	prevPub := newSSHPublicKey
	t.Cleanup(func() {
		marshalConfig = prevMarshal
		marshalBundle = prevBundle
		marshalJSON = prevJSON
		newAESCipher = prevAES
		newGCM = prevGCM
		parseRawPrivateKey = prevParse
		marshalPrivateKey = prevSSH
		newSSHPublicKey = prevPub
	})

	marshalConfig = func(config.Config) ([]byte, error) { return nil, errors.New("marshal failed") }
	if _, err := Export(cfg, store, ""); err == nil {
		t.Fatal("marshal error exported")
	}
	marshalConfig = prevMarshal

	marshalBundle = func(config.Bundle) ([]byte, error) { return nil, errors.New("bundle failed") }
	if _, err := Export(cfg, store, "correct horse"); err == nil {
		t.Fatal("bundle error exported")
	}
	marshalBundle = prevBundle

	marshalJSON = func(any) ([]byte, error) { return nil, errors.New("json failed") }
	if _, err := Export(cfg, store, "correct horse"); err == nil {
		t.Fatal("json error exported")
	}
	marshalJSON = prevJSON

	newAESCipher = func([]byte) (cipher.Block, error) { return nil, errors.New("aes failed") }
	if _, err := Export(cfg, store, "correct horse"); err == nil {
		t.Fatal("aes error exported")
	}
	env := mustEnvelope(t, "correct horse", []byte(`{"keys":[]}`))
	if _, err := openEnvelope(env, "correct horse"); err == nil {
		t.Fatal("aes error opened")
	}
	newAESCipher = prevAES

	newGCM = func(cipher.Block) (cipher.AEAD, error) { return nil, errors.New("gcm failed") }
	if _, err := Export(cfg, store, "correct horse"); err == nil {
		t.Fatal("gcm error exported")
	}
	if _, err := openEnvelope(env, "correct horse"); err == nil {
		t.Fatal("gcm error opened")
	}
	newGCM = prevGCM

	parseRawPrivateKey = func([]byte) (any, error) {
		var key *ed25519.PrivateKey
		return key, nil
	}
	if err := ValidatePrivate(mat.PrivatePEM); err == nil {
		t.Fatal("nil private key accepted")
	}
	parseRawPrivateKey = prevParse

	marshalPrivateKey = func(crypto.PrivateKey, string) (*pem.Block, error) {
		return nil, errors.New("marshal private failed")
	}
	if _, err := Generate("edge"); err == nil {
		t.Fatal("marshal private error generated")
	}
	marshalPrivateKey = prevSSH

	newSSHPublicKey = func(any) (ssh.PublicKey, error) {
		return nil, errors.New("public failed")
	}
	if _, err := Generate("edge"); err == nil {
		t.Fatal("public error generated")
	}
	if _, err := PublicLine(mat.PrivatePEM); err == nil {
		t.Fatal("public error accepted")
	}
}
