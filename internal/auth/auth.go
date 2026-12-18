// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package auth is the authentication seam (requirement 2.5).
//
// Handlers depend on this package, not on a backend. none accepts every
// request. local checks a session cookie. OIDC and LDAP would be further
// packages under this tree; no milestone schedules them.
package auth

import (
	"errors"
	"net/http"
)

// SessionCookie is the session cookie name. none does not set it.
const SessionCookie = "barnacle_session"

// ErrCredentials is returned when a username and password do not match.
var ErrCredentials = errors.New("auth: invalid credentials")

// Authenticator wraps handlers.
// none returns the handler unchanged. local redirects a browser page to
// /login when the session cookie is missing or no longer known. Paths
// under /api/ accept that cookie or HTTP Basic auth and otherwise
// answer 401, so a Prometheus client is not sent to the login page.
type Authenticator interface {
	Wrap(next http.Handler) http.Handler
}

// Login checks a password and owns the session cookie.
// A nil Login means authentication is off and the server does not mount
// /login.
type Login interface {
	// Login sets a session cookie when name and password match a configured
	// user. It returns ErrCredentials when they do not, and sets no cookie.
	Login(w http.ResponseWriter, r *http.Request, name, password string) error
	// Logout clears the session carried by r.
	Logout(w http.ResponseWriter, r *http.Request)
	// User reports the signed-in username.
	User(r *http.Request) (string, bool)
}
