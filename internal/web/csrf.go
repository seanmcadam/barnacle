// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const csrfCookie = "barnacle_csrf"

var errCSRF = errors.New("csrf check failed")

func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == 32 {
		return c.Value
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	token := hex.EncodeToString(buf)
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookie, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.cookieSecure(r),
	})
	return token
}

func checkFormCSRF(r *http.Request) error {
	c, err := r.Cookie(csrfCookie)
	formVal := r.FormValue("csrf")
	if err != nil || len(c.Value) != 32 || len(formVal) != 32 {
		return errCSRF
	}
	if subtle.ConstantTimeCompare([]byte(c.Value), []byte(formVal)) != 1 {
		return errCSRF
	}
	return nil
}

func (s *Server) cookieSecure(r *http.Request) bool {
	if r != nil && r.TLS != nil {
		return true
	}
	return s != nil && s.config().SecureCookies
}

func checkAPI(r *http.Request) error {
	if r.Header.Get("X-Barnacle-Request") != "1" {
		return errCSRF
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Host != r.Host {
		return errCSRF
	}
	return nil
}

// checkWriteCSRF guards a state-changing POST. JSON bodies and API
// clients that send X-Barnacle-Request use the API check. HTML forms,
// including a form posted to an /api/ path, send the csrf field that
// matches the barnacle_csrf cookie.
func checkWriteCSRF(r *http.Request) error {
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		return checkAPI(r)
	}
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("X-Barnacle-Request") == "1" {
		return checkAPI(r)
	}
	return checkFormCSRF(r)
}
