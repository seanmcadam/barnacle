// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestReorderTargets(t *testing.T) {
	targets := []config.Target{
		{Name: "router", Address: "192.0.2.10"},
		{Name: "pi", Address: "192.0.2.11"},
		{Name: "nas", Address: "192.0.2.12"},
	}

	t.Run("full reverse keeps every entry", func(t *testing.T) {
		got := reorderTargets(targets, []string{"nas", "pi", "router"})
		if namesOf(got) != "nas,pi,router" {
			t.Fatalf("order %s", namesOf(got))
		}
	})

	t.Run("partial unknown and duplicate names append the rest", func(t *testing.T) {
		got := reorderTargets(targets, []string{"nas", "missing", "nas", "  ", "192.0.2.10"})
		if namesOf(got) != "nas,router,pi" {
			t.Fatalf("order %s", namesOf(got))
		}
	})

	t.Run("a newly added target stays at the end", func(t *testing.T) {
		added := append(append([]config.Target(nil), targets...), config.Target{Name: "ap", Address: "192.0.2.13"})
		got := reorderTargets(added, []string{"pi", "router"})
		if namesOf(got) != "pi,router,nas,ap" {
			t.Fatalf("order %s", namesOf(got))
		}
	})
}

func TestTargetOrder(t *testing.T) {
	t.Run("home: lights carry the schedule name and the reorder script", func(t *testing.T) {
		f := reorderFixture(t)
		body := mustOK(t, f.handler(t), "/")
		for _, part := range []string{
			`data-schedule="router"`,
			`data-schedule="pi"`,
			`data-schedule="nas"`,
			`src="/static/reorder.js"`,
			`href="/device/192.0.2.10"`,
		} {
			if !strings.Contains(body, part) {
				t.Fatalf("home missing %q\n%s", part, body)
			}
		}
		code, script := get(t, f.handler(t), "/static/reorder.js")
		if code != 200 || !strings.Contains(script, "/targets/order") {
			t.Fatalf("reorder.js %d\n%s", code, script)
		}
	})

	t.Run("order: POST without CSRF is refused and a valid token persists pretty JSON", func(t *testing.T) {
		f := reorderFixture(t)
		f.cfg.Targets[2].Disabled = true
		f.cfg.Targets[1].Latency = &config.Threshold{Warn: 50, Critical: 200}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		before := readFile(t, path)

		denied := postFormCookie(t, h, "/targets/order", token, url.Values{
			"csrf": {"ffffffffffffffffffffffffffffffff"}, "order": {"nas", "pi", "router"}, "next": {"/"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		_ = denied.Body.Close()
		missing := postFormCookie(t, h, "/targets/order", token, url.Values{
			"order": {"nas", "pi", "router"}, "next": {"/"},
		})
		if missing.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf %d %s", missing.StatusCode, readBody(t, missing))
		}
		_ = missing.Body.Close()
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("csrf failure wrote config")
		}

		ok := postFormCookie(t, h, "/targets/order", token, url.Values{
			"csrf": {token}, "order": {"nas", "pi", "router"}, "next": {"/"},
		})
		if ok.StatusCode != http.StatusSeeOther || ok.Header.Get("Location") != "/" {
			t.Fatalf("reorder %d %s", ok.StatusCode, ok.Header.Get("Location"))
		}
		_ = ok.Body.Close()

		saved := readFile(t, path)
		if !bytes.HasPrefix(saved, []byte("{\n  \"")) || saved[len(saved)-1] != '\n' {
			t.Fatalf("not pretty JSON\n%s", saved)
		}
		got := mustConfig(t, saved)
		if namesOf(got.Targets) != "nas,pi,router" {
			t.Fatalf("saved order %s\n%s", namesOf(got.Targets), saved)
		}
		if !got.Targets[0].Disabled {
			t.Fatalf("disabled dropped\n%s", saved)
		}
		if got.Targets[1].Latency == nil || got.Targets[1].Latency.Warn != 50 {
			t.Fatalf("latency dropped\n%s", saved)
		}
		if got.Targets[2].Address != "192.0.2.10" {
			t.Fatalf("router fields %+v", got.Targets[2])
		}

		home := mustOK(t, h, "/")
		if lightOrder(home) != "nas,pi,router" {
			t.Fatalf("home order %s\n%s", lightOrder(home), home)
		}
	})

	t.Run("order: unknown, duplicate, and partial names keep unspecified targets", func(t *testing.T) {
		f := reorderFixture(t)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		res := postFormCookie(t, h, "/targets/order", token, url.Values{
			"csrf": {token}, "order": {"nas", "ghost", "nas", "192.0.2.10"}, "next": {"/"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("partial %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
		got := mustConfig(t, readFile(t, path))
		if namesOf(got.Targets) != "nas,router,pi" {
			t.Fatalf("merged order %s", namesOf(got.Targets))
		}
		home := mustOK(t, h, "/")
		if lightOrder(home) != "nas,router,pi" {
			t.Fatalf("home order %s\n%s", lightOrder(home), home)
		}
	})

	t.Run("order: a missing config path is refused", func(t *testing.T) {
		f := reorderFixture(t)
		h := f.handler(t)
		token := csrfFromGET(t, h, "/")
		res := postFormCookie(t, h, "/targets/order", token, url.Values{
			"csrf": {token}, "order": {"nas", "pi", "router"}, "next": {"/"},
		})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("no path %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
		home := mustOK(t, h, "/")
		if lightOrder(home) != "router,pi,nas" {
			t.Fatalf("order changed without a config path: %s", lightOrder(home))
		}
	})

	t.Run("order: a read-only config directory is refused", func(t *testing.T) {
		f := reorderFixture(t)
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if err := config.Save(path, f.cfg); err != nil {
			t.Fatal(err)
		}
		before := readFile(t, path)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		res := postFormCookie(t, h, "/targets/order", token, url.Values{
			"csrf": {token}, "order": {"nas", "pi", "router"}, "next": {"/"},
		})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("read-only %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("read-only save changed config.json")
		}
	})

	t.Run("order: a malformed form is refused", func(t *testing.T) {
		f := reorderFixture(t)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		req := httptest.NewRequest(http.MethodPost, "/targets/order", strings.NewReader("csrf="+token+"&order=%zz"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		res := do(t, h, req)
		if res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusForbidden {
			t.Fatalf("malformed %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
		got := mustConfig(t, readFile(t, path))
		if namesOf(got.Targets) != "router,pi,nas" {
			t.Fatalf("malformed form wrote %s", namesOf(got.Targets))
		}
	})

	t.Run("order: overlapping posts leave a valid permutation", func(t *testing.T) {
		f := reorderFixture(t)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		var wg sync.WaitGroup
		orders := [][]string{
			{"nas", "pi", "router"},
			{"pi", "router", "nas"},
			{"router", "nas", "pi"},
		}
		for _, order := range orders {
			wg.Add(1)
			go func(order []string) {
				defer wg.Done()
				form := url.Values{"csrf": {token}, "next": {"/"}}
				for _, name := range order {
					form.Add("order", name)
				}
				res := postFormCookie(t, h, "/targets/order", token, form)
				_ = res.Body.Close()
				if res.StatusCode != http.StatusSeeOther {
					t.Errorf("concurrent %d", res.StatusCode)
				}
			}(order)
		}
		wg.Wait()
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 3 {
			t.Fatalf("targets %d", len(got.Targets))
		}
		seen := map[string]bool{}
		for _, target := range got.Targets {
			seen[target.Name] = true
		}
		if !seen["router"] || !seen["pi"] || !seen["nas"] {
			t.Fatalf("lost a target %+v", got.Targets)
		}
		home := mustOK(t, h, "/")
		if lightOrder(home) != namesOf(got.Targets) {
			t.Fatalf("home %s config %s", lightOrder(home), namesOf(got.Targets))
		}
	})

	t.Run("auth local: POST /targets/order without a session redirects to login", func(t *testing.T) {
		f := reorderFixture(t)
		hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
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
		path := saveConfig(t, f.cfg)
		loc, err := timefmt.LoadZone(f.cfg.Timezone)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := New(Options{
			Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
			Auth: f.authn, Login: f.login, ConfigPath: path,
		})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		denied := postFormCookie(t, h, "/targets/order", "0123456789abcdef0123456789abcdef", url.Values{
			"csrf": {"0123456789abcdef0123456789abcdef"}, "order": {"nas"}, "next": {"/"},
		})
		if denied.StatusCode != http.StatusSeeOther {
			t.Fatalf("unauthenticated %d %s", denied.StatusCode, readBody(t, denied))
		}
		locURL, err := url.Parse(denied.Header.Get("Location"))
		_ = denied.Body.Close()
		if err != nil || locURL.Path != "/login" {
			t.Fatalf("location %q", denied.Header.Get("Location"))
		}
		if namesOf(mustConfig(t, readFile(t, path)).Targets) != "router,pi,nas" {
			t.Fatal("unauthenticated POST wrote config")
		}

		signedIn := postLogin(t, h, "ada", "secret")
		cookie := sessionCookie(signedIn)
		_ = signedIn.Body.Close()
		if cookie == nil {
			t.Fatal("no session cookie")
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		home := do(t, h, req)
		token := csrfOf(t, home)
		_ = home.Body.Close()
		form := url.Values{"csrf": {token}, "order": {"nas", "router", "pi"}, "next": {"/"}}
		post := httptest.NewRequest(http.MethodPost, "/targets/order", strings.NewReader(form.Encode()))
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		post.AddCookie(cookie)
		ok := do(t, h, post)
		if ok.StatusCode != http.StatusSeeOther || ok.Header.Get("Location") != "/" {
			t.Fatalf("signed-in reorder %d %s", ok.StatusCode, ok.Header.Get("Location"))
		}
		_ = ok.Body.Close()
		if namesOf(mustConfig(t, readFile(t, path)).Targets) != "nas,router,pi" {
			t.Fatalf("signed-in order %s", namesOf(mustConfig(t, readFile(t, path)).Targets))
		}
	})
}

func reorderFixture(t *testing.T) *fixture {
	t.Helper()
	now := wireNow()
	f := newFixture(t, now)
	f.target("router", "192.0.2.10")
	f.target("pi", "192.0.2.11")
	f.target("nas", "192.0.2.12")
	f.sample(t, "router", now, 0)
	f.sample(t, "pi", now, 0)
	f.sample(t, "nas", now, 0)
	return f
}

func namesOf(targets []config.Target) string {
	names := make([]string, len(targets))
	for i, target := range targets {
		names[i] = target.ScheduleName()
	}
	return strings.Join(names, ",")
}

func lightOrder(body string) string {
	var names []string
	rest := body
	for {
		const key = `data-schedule="`
		i := strings.Index(rest, key)
		if i < 0 {
			break
		}
		rest = rest[i+len(key):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			break
		}
		names = append(names, rest[:j])
		rest = rest[j+1:]
	}
	return strings.Join(names, ",")
}
