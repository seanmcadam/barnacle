// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package local is bcrypt passwords and an in-memory session cookie.
//
// Hashes live in the config (requirement 2.5). The cookie is HttpOnly and
// SameSite=Lax, and Secure when the request is HTTPS. Sessions are not
// written to disk: a restart signs everyone out. The cookie value is a
// random id. The username stays on the server.
//
// Browser pages without a session redirect to /login. Paths under /api/
// do not: Grafana's Prometheus data source cannot follow that redirect.
// Those requests are allowed when the session cookie is live or when the
// request carries HTTP Basic credentials for a configured user. Anything
// else is 401 Unauthorized with a Basic challenge. The API is not served
// anonymously.
package local

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/clock"
)

const (
	defaultTTL     = 24 * time.Hour
	maxPassword    = 72 // bcrypt ignores bytes past this
	sessionBytes   = 32
	basicChallenge = `Basic realm="barnacle", charset="UTF-8"`
)

var (
	errNoUser = errors.New("auth: local requires a user")
	errHash   = errors.New("auth: password hash")
)

// randRead fills session tokens. Tests replace it to force the token
// generation error. Production leaves crypto/rand.Read.
var randRead = rand.Read

// User is one configured account. Hash is a bcrypt password hash.
type User struct {
	Name string
	Hash string
}

// Options configures an Authenticator. TTL is the session lifetime.
// Zero TTL is 24 hours. A nil Clock is the host clock.
type Options struct {
	Users []User
	Clock clock.Clock
	TTL   time.Duration
	// SecureCookies marks the session cookie Secure on plain HTTP, for a
	// TLS reverse proxy. Direct HTTPS still sets Secure from r.TLS.
	SecureCookies bool
}

type account struct {
	name string
	hash []byte
}

type session struct {
	user string
	exp  time.Time
}

// Authenticator checks bcrypt passwords and session cookies.
type Authenticator struct {
	clock         clock.Clock
	ttl           time.Duration
	users         []account
	dummy         []byte
	secureCookies bool
	mu            sync.Mutex
	sessions      map[string]session
}

var (
	_ auth.Authenticator = (*Authenticator)(nil)
	_ auth.Login         = (*Authenticator)(nil)
)

// New returns an authenticator. At least one user is required, and each
// hash must be a bcrypt hash. A dummy hash is generated at the first
// user's cost so an unknown username still runs a compare.
func New(opt Options) (*Authenticator, error) {
	if len(opt.Users) == 0 {
		return nil, errNoUser
	}
	users := make([]account, 0, len(opt.Users))
	var firstCost int
	for i, user := range opt.Users {
		if user.Name == "" {
			return nil, errNoUser
		}
		cost, err := bcrypt.Cost([]byte(user.Hash))
		if err != nil {
			return nil, errHash
		}
		if i == 0 {
			firstCost = cost
		}
		users = append(users, account{
			name: user.Name,
			hash: append([]byte(nil), user.Hash...),
		})
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("barnacle-dummy-password"), firstCost)
	if err != nil {
		return nil, err
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	ttl := opt.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	return &Authenticator{
		clock:         clk,
		ttl:           ttl,
		users:         users,
		dummy:         dummy,
		secureCookies: opt.SecureCookies,
		sessions:      make(map[string]session),
	}, nil
}

// Wrap allows a live session cookie through. An /api/ request may instead
// present HTTP Basic auth for a configured user, which is what Grafana's
// Prometheus data source sends. A browser page with neither is redirected
// to /login. An API request with neither is 401 and is not redirected, so
// the Prometheus API stays closed without breaking a non-browser client.
func (a *Authenticator) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.User(r); ok {
			next.ServeHTTP(w, r)
			return
		}
		if apiRequest(r) {
			if a.basicOK(r) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", basicChallenge)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})
}

func apiRequest(r *http.Request) bool {
	return r != nil && r.URL != nil && strings.HasPrefix(r.URL.Path, "/api/")
}

func (a *Authenticator) basicOK(r *http.Request) bool {
	name, password, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return a.match(name, password)
}

// Login sets a session cookie when the password matches.
// A mismatch returns ErrCredentials and writes no cookie.
func (a *Authenticator) Login(w http.ResponseWriter, r *http.Request, name, password string) error {
	if !a.match(name, password) {
		return auth.ErrCredentials
	}
	token, err := newToken()
	if err != nil {
		return err
	}
	now := a.clock.Now()
	a.mu.Lock()
	a.dropExpiredLocked(now)
	a.sessions[token] = session{user: name, exp: now.Add(a.ttl)}
	a.mu.Unlock()
	http.SetCookie(w, a.sessionCookie(r, token, int(a.ttl.Seconds())))
	return nil
}

// Logout drops the session carried by r and expires the cookie.
func (a *Authenticator) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookie); err == nil && c.Value != "" {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, a.sessionCookie(r, "", -1))
}

// User reports the signed-in username. Expired sessions are deleted.
func (a *Authenticator) User(r *http.Request) (string, bool) {
	c, err := r.Cookie(auth.SessionCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	now := a.clock.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dropExpiredLocked(now)
	s, ok := a.sessions[c.Value]
	if !ok {
		return "", false
	}
	return s.user, true
}

func (a *Authenticator) dropExpiredLocked(now time.Time) {
	for token, sess := range a.sessions {
		if !now.Before(sess.exp) {
			delete(a.sessions, token)
		}
	}
}

func (a *Authenticator) match(name, password string) bool {
	if name == "" || password == "" || len(password) > maxPassword {
		_ = bcrypt.CompareHashAndPassword(a.dummy, []byte("nope"))
		return false
	}
	var hash []byte
	pw := []byte(password)
	for i := range a.users {
		user := a.users[i].name
		if len(user) == len(name) && subtle.ConstantTimeCompare([]byte(user), []byte(name)) == 1 {
			hash = a.users[i].hash
		}
	}
	if hash == nil {
		_ = bcrypt.CompareHashAndPassword(a.dummy, pw)
		return false
	}
	return bcrypt.CompareHashAndPassword(hash, pw) == nil
}

func (a *Authenticator) sessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     auth.SessionCookie,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   (r != nil && r.TLS != nil) || a.secureCookies,
	}
}

func newToken() (string, error) {
	buf := make([]byte, sessionBytes)
	if _, err := randRead(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
