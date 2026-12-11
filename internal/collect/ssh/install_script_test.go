// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

func TestInstallScripts(t *testing.T) {
	t.Run("install: the key script is idempotent and sets 700 and 600", func(t *testing.T) {
		script, err := keyScript(testLine(t))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(script, "grep -qxF") || !strings.Contains(script, "chmod 700") || !strings.Contains(script, "chmod 600") {
			t.Fatalf("%s", script)
		}
	})

	t.Run("install: the sudoers script validates with visudo and mode 0440", func(t *testing.T) {
		script, err := sudoersScript("barnacle")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(script, "visudo -cf") || !strings.Contains(script, "chmod 0440") || !strings.Contains(script, "/etc/sudoers.d/") {
			t.Fatalf("%s", script)
		}
		if !strings.Contains(script, "cmp -s") {
			t.Fatal("sudoers install is not idempotent")
		}
	})
}

func testLine(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	line, err := AuthorizedLine(string(gossh.MarshalAuthorizedKey(signer.PublicKey())), ProfileLinux, "", true)
	if err != nil {
		t.Fatal(err)
	}
	return line
}
