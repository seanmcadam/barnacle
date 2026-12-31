// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package local

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/clock"
)

func TestNilClockAndDefaultTTL(t *testing.T) {
	hash := hashPassword(t, "secret")
	a, err := New(Options{
		Users: []User{{Name: "ada", Hash: string(hash)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.ttl != defaultTTL {
		t.Fatalf("ttl %s", a.ttl)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	if err := a.Login(rec, req, "ada", "secret"); err != nil {
		t.Fatal(err)
	}
	cookie := findCookie(rec.Result(), auth.SessionCookie)
	_ = rec.Result().Body.Close()
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	user, ok := a.User(req)
	if !ok || user != "ada" {
		t.Fatalf("user %q %v", user, ok)
	}
}

func TestDummyBcryptOnRejectedCredentials(t *testing.T) {
	hash := hashPassword(t, "secret")
	a := newAuth(t, hash, clock.NewFake(time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)), time.Hour)
	if _, err := bcrypt.Cost(a.dummy); err != nil {
		t.Fatalf("dummy hash: %v", err)
	}
	cost, err := bcrypt.Cost(hash)
	if err != nil {
		t.Fatal(err)
	}
	dummyCost, err := bcrypt.Cost(a.dummy)
	if err != nil {
		t.Fatal(err)
	}
	if dummyCost != cost {
		t.Fatalf("dummy cost %d want %d", dummyCost, cost)
	}

	cases := []struct {
		name, user, password string
	}{
		{"unknown user", "no-such-user", "secret"},
		{"empty user", "", "secret"},
		{"empty password", "ada", ""},
		{"password longer than bcrypt", "ada", strings.Repeat("a", maxPassword+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/login", nil)
			err := a.Login(rec, req, tc.user, tc.password)
			if !errors.Is(err, auth.ErrCredentials) {
				t.Fatalf("err %v", err)
			}
			res := rec.Result()
			defer func() { _ = res.Body.Close() }()
			if findCookie(res, auth.SessionCookie) != nil {
				t.Fatal("rejected login set a cookie")
			}
		})
	}
}

func TestLoginTokenError(t *testing.T) {
	prev := randRead
	t.Cleanup(func() { randRead = prev })
	randFailed := errors.New("rand failed")
	randRead = func([]byte) (int, error) { return 0, randFailed }

	hash := hashPassword(t, "secret")
	a := newAuth(t, hash, clock.NewFake(time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)), time.Hour)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	err := a.Login(rec, req, "ada", "secret")
	if !errors.Is(err, randFailed) {
		t.Fatalf("err %v", err)
	}
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	if findCookie(res, auth.SessionCookie) != nil {
		t.Fatal("token error set a cookie")
	}
	if len(a.sessions) != 0 {
		t.Fatalf("sessions %d", len(a.sessions))
	}
}
