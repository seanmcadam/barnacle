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
package local

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/clock"
)

const (
	defaultTTL   = 24 * time.Hour
	maxPassword  = 72 // bcrypt ignores bytes past this
	sessionBytes = 32
)

var (
	errNoUser = errors.New("auth: local requires a user")
	errHash   = errors.New("auth: password hash")
)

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
	clock    clock.Clock
	ttl      time.Duration
	users    []account
	dummy    []byte
	mu       sync.Mutex
	sessions map[string]session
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
		clock:    clk,
		ttl:      ttl,
		users:    users,
		dummy:    dummy,
		sessions: make(map[string]session),
	}, nil
}

// Wrap redirects to /login when r has no live session.
func (a *Authenticator) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.User(r); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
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

// User reports the signed-in username. An expired session is deleted.
func (a *Authenticator) User(r *http.Request) (string, bool) {
	c, err := r.Cookie(auth.SessionCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	now := a.clock.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return "", false
	}
	if !now.Before(s.exp) {
		delete(a.sessions, c.Value)
		return "", false
	}
	return s.user, true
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
		Secure:   r != nil && r.TLS != nil,
	}
}

func newToken() (string, error) {
	buf := make([]byte, sessionBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
