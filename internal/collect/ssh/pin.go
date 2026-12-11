// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"errors"

	gossh "golang.org/x/crypto/ssh"
)

// ErrHostKey is returned when the server presents a different key than the
// one pinned in config. The previous pin is left unchanged.
var ErrHostKey = errors.New("ssh: host key changed")

// Pin returns the fingerprint to store.
// An empty pinned key is replaced by the presented key (trust on first use).
// A matching key returns the same pin. A different key returns ErrHostKey
// and the previous pin, so the caller does not overwrite it.
func Pin(pinned string, presented gossh.PublicKey) (string, error) {
	if presented == nil {
		return pinned, errors.New("ssh: no host key")
	}
	fp := gossh.FingerprintSHA256(presented)
	if pinned == "" {
		return fp, nil
	}
	if pinned == fp {
		return pinned, nil
	}
	return pinned, ErrHostKey
}
