// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package local

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/clock"
)

func TestLogin(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	hash := hashPassword(t, "secret")
	clk := clock.NewFake(now)
	a := newAuth(t, hash, clk, time.Hour)

	t.Run("auth local: GET / with no session redirects to login", func(t *testing.T) {
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		a.Wrap(next).ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("status %d", rec.Code)
		}
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if loc.Path != "/login" {
			t.Fatalf("location %q", rec.Header().Get("Location"))
		}
	})

	t.Run("auth local: a bcrypt password sets a session cookie and then / returns 200", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		if err := a.Login(rec, req, "ada", "secret"); err != nil {
			t.Fatal(err)
		}
		res := rec.Result()
		defer func() { _ = res.Body.Close() }()
		cookie := findCookie(res, auth.SessionCookie)
		if cookie == nil {
			t.Fatal("no session cookie")
		}
		if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Secure {
			t.Fatalf("cookie %+v", cookie)
		}
		if cookie.Path != "/" {
			t.Fatalf("path %q", cookie.Path)
		}

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := a.User(r)
			if !ok || user != "ada" {
				t.Errorf("user %q %v", user, ok)
			}
			w.WriteHeader(http.StatusOK)
			if _, err := io.WriteString(w, "home"); err != nil {
				t.Errorf("write: %v", err)
			}
		})
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		a.Wrap(next).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "home" {
			t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
		}
	})

	t.Run("wrong password sets no session cookie", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		err := a.Login(rec, req, "ada", "nope")
		if !errors.Is(err, auth.ErrCredentials) {
			t.Fatalf("err %v", err)
		}
		res := rec.Result()
		defer func() { _ = res.Body.Close() }()
		if findCookie(res, auth.SessionCookie) != nil {
			t.Fatal("wrong password set a cookie")
		}
		if rec.Header().Get("Set-Cookie") != "" {
			t.Fatalf("set-cookie %q", rec.Header().Get("Set-Cookie"))
		}
	})
}

func TestUnknownUserAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	hash := hashPassword(t, "secret")
	clk := clock.NewFake(now)
	a := newAuth(t, hash, clk, time.Hour)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	if err := a.Login(rec, req, "no-such-user", "secret"); !errors.Is(err, auth.ErrCredentials) {
		t.Fatalf("unknown user err %v", err)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/login", nil)
	if err := a.Login(rec, req, "ada", "secret"); err != nil {
		t.Fatal(err)
	}
	cookie := findCookie(rec.Result(), auth.SessionCookie)
	if cookie == nil {
		t.Fatal("no cookie")
	}
	_ = rec.Result().Body.Close()

	clk.Advance(time.Hour + time.Second)
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	if _, ok := a.User(req); ok {
		t.Fatal("expired session was accepted")
	}
	rec = httptest.NewRecorder()
	a.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("wrapped handler ran")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestSecureCookie(t *testing.T) {
	hash := hashPassword(t, "secret")
	a := newAuth(t, hash, clock.NewFake(time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)), time.Hour)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := a.Login(w, r, "ada", "secret"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	defer ts.Close()
	res, err := ts.Client().PostForm(ts.URL, url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	cookie := findCookie(res, auth.SessionCookie)
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly {
		t.Fatalf("cookie %+v", cookie)
	}
}

func TestSecureCookiesOption(t *testing.T) {
	hash := hashPassword(t, "secret")
	a, err := New(Options{
		Users: []User{{Name: "ada", Hash: string(hash)}},
		Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)),
		TTL:   time.Hour, SecureCookies: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	if err := a.Login(rec, req, "ada", "secret"); err != nil {
		t.Fatal(err)
	}
	cookie := findCookie(rec.Result(), auth.SessionCookie)
	if cookie == nil || !cookie.Secure {
		t.Fatalf("cookie %+v", cookie)
	}
}

func TestAbandonedSessionsExpire(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	hash := hashPassword(t, "secret")
	clk := clock.NewFake(now)
	a := newAuth(t, hash, clk, time.Hour)
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		if err := a.Login(rec, req, "ada", "secret"); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.sessions) != 5 {
		t.Fatalf("sessions %d", len(a.sessions))
	}
	clk.Advance(time.Hour + time.Second)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	if err := a.Login(rec, req, "ada", "secret"); err != nil {
		t.Fatal(err)
	}
	if len(a.sessions) != 1 {
		t.Fatalf("expired sessions remained: %d", len(a.sessions))
	}
}

func TestLogout(t *testing.T) {
	hash := hashPassword(t, "secret")
	a := newAuth(t, hash, clock.NewFake(time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)), time.Hour)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	if err := a.Login(rec, req, "ada", "secret"); err != nil {
		t.Fatal(err)
	}
	cookie := findCookie(rec.Result(), auth.SessionCookie)
	_ = rec.Result().Body.Close()

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(cookie)
	a.Logout(rec, req)
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	if _, ok := a.User(req); ok {
		t.Fatal("logout left the session")
	}
}

func TestAPIAuth(t *testing.T) {
	hash := hashPassword(t, "secret")
	a := newAuth(t, hash, clock.NewFake(time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)), time.Hour)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := a.User(r)
		if user != "" && user != "ada" {
			t.Errorf("user %q", user)
		}
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, "ok"); err != nil {
			t.Errorf("write: %v", err)
		}
	})
	wrapped := a.Wrap(next)

	t.Run("auth local: an api request with no session is 401, not a redirect to login", func(t *testing.T) {
		for _, path := range []string{"/api/v1/query", "/api/v1/query_range", "/api/config"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			wrapped.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s status %d", path, rec.Code)
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("%s location %q", path, rec.Header().Get("Location"))
			}
			authn := rec.Header().Get("WWW-Authenticate")
			if !strings.Contains(authn, "Basic") || !strings.Contains(authn, `realm="barnacle"`) {
				t.Fatalf("%s www-authenticate %q", path, authn)
			}
			if rec.Body.String() == "ok" {
				t.Fatalf("%s ran the handler", path)
			}
		}
	})

	t.Run("auth local: basic auth allows an api request", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/query?query=1%2B1", nil)
		req.SetBasicAuth("ada", "secret")
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
		}
	})

	t.Run("auth local: a wrong basic password on the api is 401", func(t *testing.T) {
		for _, cred := range [][2]string{{"ada", "nope"}, {"no-such-user", "secret"}} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/query_range", nil)
			req.SetBasicAuth(cred[0], cred[1])
			wrapped.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || rec.Body.String() == "ok" {
				t.Fatalf("%s status %d body %q", cred[0], rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("location %q", rec.Header().Get("Location"))
			}
		}
	})

	t.Run("auth local: a page with basic auth and no session still redirects to login", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("ada", "secret")
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("status %d", rec.Code)
		}
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if loc.Path != "/login" || rec.Body.String() == "ok" {
			t.Fatalf("location %q body %q", rec.Header().Get("Location"), rec.Body.String())
		}
	})

	t.Run("auth local: a session cookie still allows the api", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		if err := a.Login(rec, req, "ada", "secret"); err != nil {
			t.Fatal(err)
		}
		cookie := findCookie(rec.Result(), auth.SessionCookie)
		_ = rec.Result().Body.Close()
		if cookie == nil {
			t.Fatal("no cookie")
		}
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/api/v1/query", nil)
		req.AddCookie(cookie)
		wrapped.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
		}
	})
}

func TestNewRejects(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("empty users accepted")
	}
	if _, err := New(Options{Users: []User{{Name: "ada", Hash: "nope"}}}); err == nil {
		t.Fatal("bad hash accepted")
	}
	hash := hashPassword(t, "secret")
	if _, err := New(Options{Users: []User{{Name: "", Hash: string(hash)}}}); err == nil {
		t.Fatal("empty username accepted")
	}
}

func newAuth(t *testing.T, hash []byte, clk clock.Clock, ttl time.Duration) *Authenticator {
	t.Helper()
	a, err := New(Options{
		Users: []User{{Name: "ada", Hash: string(hash)}},
		Clock: clk,
		TTL:   ttl,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func hashPassword(t *testing.T, password string) []byte {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func findCookie(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}
