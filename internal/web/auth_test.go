// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/config"
)

func TestAuth(t *testing.T) {
	t.Run("auth none: GET / returns 200 with no cookie", func(t *testing.T) {
		f := newFixture(t, wireNow())
		res := do(t, f.handler(t), httptest.NewRequest(http.MethodGet, "/", nil))
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if len(res.Cookies()) != 0 || res.Header.Get("Set-Cookie") != "" {
			t.Fatalf("cookies %v header %q", res.Cookies(), res.Header.Get("Set-Cookie"))
		}
		body := mustRead(t, res)
		if !strings.Contains(body, `id="status"`) {
			t.Fatal("home page missing")
		}
	})

	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	localAuth := func(t *testing.T) (*fixture, http.Handler) {
		t.Helper()
		f := newFixture(t, wireNow())
		f.cfg.Auth = config.AuthConfig{
			Mode:  config.AuthLocal,
			Users: []config.User{{Name: "ada", PasswordHash: string(hash)}},
		}
		a, err := local.New(local.Options{
			Users: []local.User{{Name: "ada", Hash: string(hash)}},
			Clock: f.clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		f.authn = a
		f.login = a
		return f, f.handler(t)
	}

	t.Run("auth local: GET / with no session redirects to login", func(t *testing.T) {
		_, h := localAuth(t)
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/", nil))
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if loc.Path != "/login" {
			t.Fatalf("location %q", res.Header.Get("Location"))
		}
		login := mustOK(t, h, "/login")
		if !strings.Contains(login, "<form") || !strings.Contains(login, `name="password"`) {
			t.Fatalf("login form\n%s", login)
		}
	})

	t.Run("auth local: a bcrypt password sets a session cookie and then / returns 200", func(t *testing.T) {
		_, h := localAuth(t)
		res := postLogin(t, h, "ada", "secret")
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if loc.Path != "/" {
			t.Fatalf("location %q", res.Header.Get("Location"))
		}
		cookie := sessionCookie(res)
		if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Secure || cookie.Path != "/" {
			t.Fatalf("cookie %+v", cookie)
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		home := do(t, h, req)
		defer func() { _ = home.Body.Close() }()
		if home.StatusCode != http.StatusOK {
			t.Fatalf("home %d", home.StatusCode)
		}
		body := mustRead(t, home)
		if !strings.Contains(body, `id="status"`) || !strings.Contains(body, "Sign out") {
			t.Fatal("signed-in home")
		}

		req = httptest.NewRequest(http.MethodGet, "/login", nil)
		req.AddCookie(cookie)
		againLogin := do(t, h, req)
		defer func() { _ = againLogin.Body.Close() }()
		if againLogin.StatusCode != http.StatusSeeOther {
			t.Fatalf("login while signed in: %d", againLogin.StatusCode)
		}
		signedIn, err := url.Parse(againLogin.Header.Get("Location"))
		if err != nil || signedIn.Path != "/" {
			t.Fatalf("location %q", againLogin.Header.Get("Location"))
		}

		req = httptest.NewRequest(http.MethodPost, "/logout", nil)
		req.AddCookie(cookie)
		out := do(t, h, req)
		defer func() { _ = out.Body.Close() }()
		if out.StatusCode != http.StatusSeeOther {
			t.Fatalf("logout %d", out.StatusCode)
		}
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		again := do(t, h, req)
		defer func() { _ = again.Body.Close() }()
		if again.StatusCode != http.StatusSeeOther {
			t.Fatalf("session survived logout: %d", again.StatusCode)
		}
	})

	t.Run("auth local: a wrong password stays on the login form", func(t *testing.T) {
		_, h := localAuth(t)
		res := postLogin(t, h, "ada", "nope")
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if res.Header.Get("Location") != "" {
			t.Fatalf("redirected to %q", res.Header.Get("Location"))
		}
		if sessionCookie(res) != nil || res.Header.Get("Set-Cookie") != "" {
			t.Fatal("wrong password set a cookie")
		}
		body := mustRead(t, res)
		for _, part := range []string{"<form", `name="password"`, "Invalid username or password.", `value="ada"`} {
			if !strings.Contains(body, part) {
				t.Fatalf("form missing %q\n%s", part, body)
			}
		}
	})
}

func postLogin(t *testing.T, h http.Handler, user, password string) *http.Response {
	t.Helper()
	form := url.Values{}
	form.Set("username", user)
	form.Set("password", password)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return do(t, h, req)
}

func sessionCookie(res *http.Response) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == auth.SessionCookie {
			return c
		}
	}
	return nil
}

func mustRead(t *testing.T, res *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
