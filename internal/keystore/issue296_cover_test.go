// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package keystore

import (
	"encoding/base64"
	"testing"
)

func TestEnvelopeSaltBoundsAndEmptyKey(t *testing.T) {
	env := mustEnvelope(t, "correct horse", []byte(`{"keys":[]}`))
	long := env
	long.Salt = base64.StdEncoding.EncodeToString(make([]byte, 65))
	if _, err := openEnvelope(long, "correct horse"); err == nil {
		t.Fatal("long salt opened")
	}
	if err := ValidatePrivate(nil); err == nil {
		t.Fatal("empty private key accepted")
	}
	if _, err := Generate("one\ntwo"); err == nil {
		t.Fatal("multiline comment accepted")
	}
}
