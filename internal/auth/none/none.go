// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package none accepts every request.
//
// It is the auth backend when config selects none, and the default when
// the field is empty. It does not set a session cookie.
package none

import (
	"net/http"

	"github.com/seanmcadam/barnacle/internal/auth"
)

// Authenticator accepts every request.
type Authenticator struct{}

var _ auth.Authenticator = Authenticator{}

// Wrap returns next unchanged. It does not write a cookie.
func (Authenticator) Wrap(next http.Handler) http.Handler { return next }
