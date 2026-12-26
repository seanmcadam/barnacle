// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package keystore_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"reflect"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/keystore"
	"golang.org/x/crypto/ssh"
)

func TestGenerate(t *testing.T) {
	mat, err := keystore.Generate("pc")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mat.Public, "ssh-ed25519 ") || !strings.HasSuffix(mat.Public, " pc\n") {
		t.Fatalf("public = %q", mat.Public)
	}
	if bytes.Contains([]byte(mat.Public), []byte("PRIVATE KEY")) {
		t.Fatal("public line contains a private key")
	}
	line, err := keystore.PublicLine(mat.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(mat.Public, strings.TrimRight(line, "\n")) {
		t.Fatalf("public %q does not match PEM %q", mat.Public, line)
	}
	if err := keystore.ValidatePrivate(mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	if _, err := keystore.Generate("bad\ncomment"); err == nil {
		t.Fatal("newline comment was accepted")
	}
	if err := keystore.ValidatePrivate([]byte("nope")); err == nil {
		t.Fatal("invalid PEM was accepted")
	}
	if err := keystore.ValidatePrivate(nil); err == nil {
		t.Fatal("empty PEM was accepted")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(rsaKey, "rsa")
	if err != nil {
		t.Fatal(err)
	}
	if err := keystore.ValidatePrivate(pem.EncodeToMemory(block)); err == nil {
		t.Fatal("RSA private key was accepted")
	}
}

func TestKeyStoreMethodSet(t *testing.T) {
	typ := reflect.TypeOf((*keystore.KeyStore)(nil)).Elem()
	for i := range typ.NumMethod() {
		method := typ.Method(i)
		for j := range method.Type.NumIn() {
			in := method.Type.In(j)
			if strings.Contains(in.PkgPath(), "internal/storage") || strings.Contains(in.String(), "storage.") {
				t.Fatalf("method %s parameter %s", method.Name, in)
			}
		}
		for j := range method.Type.NumOut() {
			out := method.Type.Out(j)
			if strings.Contains(out.PkgPath(), "internal/storage") {
				t.Fatalf("method %s result %s", method.Name, out)
			}
		}
	}
}
