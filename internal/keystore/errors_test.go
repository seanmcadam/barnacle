// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package keystore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"golang.org/x/crypto/argon2"
)

func TestGeneratePublicLineErrors(t *testing.T) {
	if _, err := PublicLine([]byte("nope")); err == nil {
		t.Fatal("invalid PEM accepted")
	}
	if _, err := Generate("ok"); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateReaderError(t *testing.T) {
	prev := randReader
	t.Cleanup(func() { randReader = prev })
	randReader = failReader{err: errors.New("entropy exhausted")}
	if _, err := Generate("edge"); err == nil {
		t.Fatal("generate succeeded")
	}
}

func TestParseRawPKCS8AndNilPointer(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := ValidatePrivate(pemBytes); err != nil {
		t.Fatal(err)
	}
	line, err := PublicLine(pemBytes)
	if err != nil || !strings.HasPrefix(line, "ssh-ed25519 ") {
		t.Fatalf("public %q %v", line, err)
	}

	if _, err := parseRaw(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("short")})); err == nil {
		t.Fatal("truncated OpenSSH key accepted")
	}
}

func TestExportRestoreErrors(t *testing.T) {
	mat, err := Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	store := mapStore{"edge": mat.PrivatePEM}
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}

	bad := cfg
	bad.Timezone = "not-a-zone"
	if _, err := Export(bad, store, ""); err == nil {
		t.Fatal("invalid config exported")
	}

	inline := cfg
	inline.KeyStore.Mode = config.ModeInline
	inline.KeyStore.InlineAck = true
	inline.KeyStore.Keys = []config.KeyRef{{ID: "edge", PrivateKey: string(mat.PrivatePEM)}}
	if _, err := Export(inline, store, "correct horse"); err == nil {
		t.Fatal("inline include-keys exported")
	}
	if _, err := Export(cfg, nil, "correct horse"); err == nil {
		t.Fatal("nil store exported")
	}
	if _, err := Export(cfg, mapStore{}, "correct horse"); err == nil {
		t.Fatal("missing key exported")
	}

	prev := randReader
	t.Cleanup(func() { randReader = prev })
	randReader = failReader{err: errors.New("salt failed")}
	if _, err := Export(cfg, store, "correct horse"); err == nil {
		t.Fatal("salt error exported")
	}
	randReader = &onceReader{n: sealSaltLen}
	if _, err := Export(cfg, store, "correct horse"); err == nil {
		t.Fatal("nonce error exported")
	}
	randReader = prev

	exp, err := Export(cfg, store, "correct horse")
	if err != nil {
		t.Fatal(err)
	}

	if err := Restore(exp.Document, "correct horse", nil); err == nil {
		t.Fatal("nil store restored")
	}
	if err := Restore(exp.Document, "", store); err == nil {
		t.Fatal("empty passphrase restored")
	}
	if err := Restore([]byte("not json"), "correct horse", store); err == nil {
		t.Fatal("bad document restored")
	}
	plainDoc, err := config.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Restore(plainDoc, "correct horse", store); err == nil {
		t.Fatal("document without keys restored")
	}

	dest := mapStore{}
	if err := Restore(exp.Document, "correct horse", dest); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dest["edge"], mat.PrivatePEM) {
		t.Fatal("restored bytes differ")
	}
}

func TestOpenEnvelopeDecodeErrors(t *testing.T) {
	env := mustEnvelope(t, "correct horse", []byte(`{"keys":[]}`))

	badVersion := env
	badVersion.Version = 2
	if _, err := openEnvelope(badVersion, "correct horse"); err == nil {
		t.Fatal("bad version opened")
	}

	badSalt := env
	badSalt.Salt = "!!!!"
	if _, err := openEnvelope(badSalt, "correct horse"); err == nil {
		t.Fatal("bad salt opened")
	}

	shortSalt := env
	shortSalt.Salt = base64.StdEncoding.EncodeToString([]byte("short"))
	if _, err := openEnvelope(shortSalt, "correct horse"); err == nil {
		t.Fatal("short salt opened")
	}

	badNonce := env
	badNonce.Nonce = "!!!!"
	if _, err := openEnvelope(badNonce, "correct horse"); err == nil {
		t.Fatal("bad nonce opened")
	}

	badCipher := env
	badCipher.Ciphertext = "!!!!"
	if _, err := openEnvelope(badCipher, "correct horse"); err == nil {
		t.Fatal("bad ciphertext opened")
	}

	shortNonce := env
	shortNonce.Nonce = base64.StdEncoding.EncodeToString([]byte("1234"))
	if _, err := openEnvelope(shortNonce, "correct horse"); err == nil {
		t.Fatal("short nonce opened")
	}

	if _, err := openEnvelope(env, "wrong horse"); err == nil {
		t.Fatal("wrong passphrase opened")
	}
}

func TestDecodeSealedErrors(t *testing.T) {
	if _, err := decodeSealed([]byte("not json")); err == nil {
		t.Fatal("bad json accepted")
	}
	if _, err := decodeSealed([]byte(`{"keys":[{"id":"../x","privateKey":"YQ=="}]}`)); err == nil {
		t.Fatal("bad id accepted")
	}
	mat, err := Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	dup, err := json.Marshal(sealedKeys{Keys: []sealedKey{
		{ID: "edge", PrivateKey: base64.StdEncoding.EncodeToString(mat.PrivatePEM)},
		{ID: "edge", PrivateKey: base64.StdEncoding.EncodeToString(mat.PrivatePEM)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSealed(dup); err == nil {
		t.Fatal("duplicate id accepted")
	}
	if _, err := decodeSealed([]byte(`{"keys":[{"id":"edge","privateKey":"!!!!"}]}`)); err == nil {
		t.Fatal("bad key base64 accepted")
	}
	if _, err := decodeSealed([]byte(`{"keys":[{"id":"edge","privateKey":"YQ=="}]}`)); err == nil {
		t.Fatal("invalid private key accepted")
	}

	plain, err := json.Marshal(sealedKeys{Keys: []sealedKey{
		{ID: "edge", PrivateKey: base64.StdEncoding.EncodeToString(mat.PrivatePEM)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	env := mustEnvelope(t, "correct horse", plain)
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
	doc, err := config.MarshalBundle(config.Bundle{Config: cfg, Keys: &env})
	if err != nil {
		t.Fatal(err)
	}
	dest := mapStore{}
	if err := Restore(doc, "correct horse", dest); err != nil {
		t.Fatal(err)
	}

	badPlain := mustEnvelope(t, "correct horse", []byte("not-json"))
	badDoc, err := config.MarshalBundle(config.Bundle{Config: cfg, Keys: &badPlain})
	if err != nil {
		t.Fatal(err)
	}
	if err := Restore(badDoc, "correct horse", mapStore{}); err == nil {
		t.Fatal("undecodable keys restored")
	}
}

func TestRestoreRollback(t *testing.T) {
	first, err := Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Generate("core")
	if err != nil {
		t.Fatal(err)
	}
	src := mapStore{"edge": first.PrivatePEM, "core": second.PrivatePEM}
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}, {ID: "core"}}
	exp, err := Export(cfg, src, "correct horse")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("get error rolls back keys already written", func(t *testing.T) {
		dest := &hookStore{
			inner:  mapStore{},
			getErr: map[string]error{"core": errors.New("keystore: disk failed")},
		}
		if err := Restore(exp.Document, "correct horse", dest); err == nil {
			t.Fatal("restore succeeded")
		}
		if _, err := dest.Get("edge"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("edge remained: %v", err)
		}
	})

	t.Run("put error deletes a key that was not previously stored", func(t *testing.T) {
		dest := &hookStore{
			inner:  mapStore{},
			putErr: map[string]error{"core": errors.New("keystore: disk full")},
		}
		if err := Restore(exp.Document, "correct horse", dest); err == nil {
			t.Fatal("restore succeeded")
		}
		if _, err := dest.Get("edge"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("edge remained: %v", err)
		}
	})

	t.Run("rollback delete not found is ignored", func(t *testing.T) {
		dest := &hookStore{
			inner:     mapStore{},
			putErr:    map[string]error{"core": errors.New("keystore: disk full")},
			deleteErr: map[string]error{"edge": ErrNotFound},
		}
		if err := Restore(exp.Document, "correct horse", dest); err == nil {
			t.Fatal("restore succeeded")
		}
	})

	t.Run("rollback put error is returned after a later put fails", func(t *testing.T) {
		kept, err := Generate("kept")
		if err != nil {
			t.Fatal(err)
		}
		dest := &hookStore{
			inner:  mapStore{"edge": kept.PrivatePEM, "core": kept.PrivatePEM},
			putErr: map[string]error{"core": errors.New("keystore: disk full")},
		}
		dest.putHook = func(id string, pem []byte) error {
			if id == "core" {
				return errors.New("keystore: disk full")
			}
			if id == "edge" && bytes.Equal(pem, kept.PrivatePEM) {
				return errors.New("keystore: rollback failed")
			}
			return dest.inner.Put(id, pem)
		}
		if err := Restore(exp.Document, "correct horse", dest); err == nil {
			t.Fatal("restore succeeded")
		}
	})

	t.Run("rollback delete error is returned", func(t *testing.T) {
		dest := &hookStore{
			inner:     mapStore{},
			putErr:    map[string]error{"core": errors.New("keystore: disk full")},
			deleteErr: map[string]error{"edge": errors.New("keystore: delete failed")},
		}
		if err := Restore(exp.Document, "correct horse", dest); err == nil {
			t.Fatal("restore succeeded")
		}
	})
}

type failReader struct{ err error }

func (r failReader) Read([]byte) (int, error) { return 0, r.err }

type onceReader struct {
	n    int
	used int
}

func (r *onceReader) Read(p []byte) (int, error) {
	if r.used >= r.n {
		return 0, io.ErrUnexpectedEOF
	}
	n := len(p)
	if r.used+n > r.n {
		n = r.n - r.used
	}
	for i := 0; i < n; i++ {
		p[i] = 1
	}
	r.used += n
	return n, nil
}

type mapStore map[string][]byte

func (m mapStore) Put(id string, privateKey []byte) error {
	m[id] = append([]byte(nil), privateKey...)
	return nil
}

func (m mapStore) Get(id string) ([]byte, error) {
	pem, ok := m[id]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), pem...), nil
}

func (m mapStore) Delete(id string) error {
	if _, ok := m[id]; !ok {
		return ErrNotFound
	}
	delete(m, id)
	return nil
}

func (m mapStore) List() ([]string, error) {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	return ids, nil
}

type hookStore struct {
	inner     mapStore
	getErr    map[string]error
	putErr    map[string]error
	deleteErr map[string]error
	putHook   func(id string, pem []byte) error
}

func (s *hookStore) Put(id string, privateKey []byte) error {
	if s.putHook != nil {
		return s.putHook(id, privateKey)
	}
	if err := s.putErr[id]; err != nil {
		return err
	}
	return s.inner.Put(id, privateKey)
}

func (s *hookStore) Get(id string) ([]byte, error) {
	if err := s.getErr[id]; err != nil {
		return nil, err
	}
	return s.inner.Get(id)
}

func (s *hookStore) Delete(id string) error {
	if err := s.deleteErr[id]; err != nil {
		return err
	}
	return s.inner.Delete(id)
}

func (s *hookStore) List() ([]string, error) { return s.inner.List() }

func mustEnvelope(t *testing.T, passphrase string, plain []byte) config.Envelope {
	t.Helper()
	salt := bytes.Repeat([]byte{2}, sealSaltLen)
	key := argon2.IDKey([]byte(passphrase), salt, sealTime, sealMemory, sealThreads, sealKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{3}, gcm.NonceSize())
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
	}
}
