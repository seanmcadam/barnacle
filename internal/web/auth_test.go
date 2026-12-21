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
		for _, c := range res.Cookies() {
			if c.Name != csrfCookie {
				t.Fatalf("cookies %v header %q", res.Cookies(), res.Header.Get("Set-Cookie"))
			}
		}
		if sessionCookie(res) != nil {
			t.Fatal("session cookie was set")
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

	t.Run("auth local: prometheus query APIs without a session are 401, and basic auth is accepted", func(t *testing.T) {
		_, h := localAuth(t)
		paths := []string{
			"/api/v1/query?query=1%2B1",
			"/api/v1/query_range?query=up&start=0&end=60&step=30",
			"/api/config",
		}
		for _, path := range paths {
			res := do(t, h, httptest.NewRequest(http.MethodGet, path, nil))
			body := mustRead(t, res)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s status %d body %s", path, res.StatusCode, body)
			}
			if res.Header.Get("Location") != "" {
				t.Fatalf("%s location %q", path, res.Header.Get("Location"))
			}
			www := res.Header.Get("WWW-Authenticate")
			if !strings.Contains(www, "Basic") || !strings.Contains(www, `realm="barnacle"`) {
				t.Fatalf("%s www-authenticate %q", path, www)
			}
			if strings.Contains(body, `"resultType"`) || strings.Contains(body, `"passwordHash"`) {
				t.Fatalf("%s leaked a payload\n%s", path, body)
			}
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/query?query=1%2B1", nil)
		req.SetBasicAuth("ada", "secret")
		okRes := do(t, h, req)
		okBody := mustRead(t, okRes)
		_ = okRes.Body.Close()
		if okRes.StatusCode != http.StatusOK {
			t.Fatalf("basic query %d %s", okRes.StatusCode, okBody)
		}
		kind, value := scalarResult(t, okBody)
		if kind != "scalar" || value != "2" {
			t.Fatalf("basic query %s %s\n%s", kind, value, okBody)
		}

		req = httptest.NewRequest(http.MethodGet, "/api/v1/query_range?query=up&start=0&end=60&step=30", nil)
		req.SetBasicAuth("ada", "nope")
		bad := do(t, h, req)
		badBody := mustRead(t, bad)
		_ = bad.Body.Close()
		if bad.StatusCode != http.StatusUnauthorized || bad.Header.Get("Location") != "" || strings.Contains(badBody, `"resultType"`) {
			t.Fatalf("wrong password %d location %q body %s", bad.StatusCode, bad.Header.Get("Location"), badBody)
		}

		req = httptest.NewRequest(http.MethodGet, "/api/v1/query_range?query=up&start=0&end=60&step=30", nil)
		req.SetBasicAuth("ada", "secret")
		rangeRes := do(t, h, req)
		rangeBody := mustRead(t, rangeRes)
		_ = rangeRes.Body.Close()
		if rangeRes.StatusCode != http.StatusOK || !strings.Contains(rangeBody, `"resultType": "matrix"`) {
			t.Fatalf("basic query_range %d %s", rangeRes.StatusCode, rangeBody)
		}

		req = httptest.NewRequest(http.MethodGet, "/api/config", nil)
		req.SetBasicAuth("ada", "secret")
		req.Header.Set("X-Barnacle-Request", "1")
		cfgRes := do(t, h, req)
		cfgBody := mustRead(t, cfgRes)
		_ = cfgRes.Body.Close()
		if cfgRes.StatusCode != http.StatusOK || !strings.Contains(cfgBody, `"local"`) {
			t.Fatalf("basic config %d %s", cfgRes.StatusCode, cfgBody)
		}

		signedIn := postLogin(t, h, "ada", "secret")
		cookie := sessionCookie(signedIn)
		_ = signedIn.Body.Close()
		if cookie == nil {
			t.Fatal("no session cookie")
		}
		req = httptest.NewRequest(http.MethodGet, "/api/v1/query?query=1%2B1", nil)
		req.AddCookie(cookie)
		withCookie := do(t, h, req)
		cookieBody := mustRead(t, withCookie)
		_ = withCookie.Body.Close()
		if withCookie.StatusCode != http.StatusOK {
			t.Fatalf("cookie query %d %s", withCookie.StatusCode, cookieBody)
		}
		kind, value = scalarResult(t, cookieBody)
		if kind != "scalar" || value != "2" {
			t.Fatalf("cookie query %s %s", kind, value)
		}

		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("ada", "secret")
		page := do(t, h, req)
		_ = page.Body.Close()
		if page.StatusCode != http.StatusSeeOther {
			t.Fatalf("page with basic auth: %d", page.StatusCode)
		}
		loc, err := url.Parse(page.Header.Get("Location"))
		if err != nil || loc.Path != "/login" {
			t.Fatalf("location %q", page.Header.Get("Location"))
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
