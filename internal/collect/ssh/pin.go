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

// ErrUnconfirmed is returned when no pin is stored and the operator has
// not yet confirmed the presented fingerprint. The presented key is not
// stored.
var ErrUnconfirmed = errors.New("ssh: host key is not confirmed")

// Pin returns the fingerprint to store.
// An empty pinned key does not accept the presented key. The caller
// shows that fingerprint and stores it only after the operator confirms
// it. A matching key returns the same pin. A different key returns
// ErrHostKey and the previous pin, so the caller does not overwrite it.
func Pin(pinned string, presented gossh.PublicKey) (string, error) {
	if presented == nil {
		return pinned, errors.New("ssh: no host key")
	}
	fp := gossh.FingerprintSHA256(presented)
	if pinned == "" {
		return fp, ErrUnconfirmed
	}
	if pinned == fp {
		return pinned, nil
	}
	return pinned, ErrHostKey
}

// Confirm reports whether presented may be stored as the pin.
// stored is the fingerprint already in config. submitted is the
// fingerprint the operator confirmed. An empty stored pin is accepted
// only when submitted matches presented.
func Confirm(stored, submitted, presented string) error {
	if presented == "" {
		return errors.New("ssh: no host key")
	}
	if stored != "" {
		if presented != stored {
			return ErrHostKey
		}
		return nil
	}
	if submitted == "" {
		return ErrUnconfirmed
	}
	if submitted != presented {
		return ErrHostKey
	}
	return nil
}
