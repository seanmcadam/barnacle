// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/config"
	"golang.org/x/crypto/bcrypt"
)

const (
	headerLogoLink = `class="tug-banner-link" href="https://github.com/seanmcadam/barnacle" target="_blank" rel="noopener noreferrer"`
	headerBanner   = `src="/static/tug-banner.jpg"`
)

func TestSharedHeader(t *testing.T) {
	_, h := wireframe(t)
	_, ifaceH := ifaceFixture(t, wireNow(), "eth0")
	keysH, _ := keyServer(t, config.ModeKeystore, false)

	pages := []struct {
		name string
		h    http.Handler
		path string
		nav  string
	}{
		{name: "home", h: h, path: "/"},
		{name: "config", h: h, path: "/config", nav: "config"},
		{name: "logs", h: h, path: "/logs", nav: "logs"},
		{name: "probe", h: h, path: "/probe", nav: "probe"},
		{name: "graph uplink", h: h, path: "/graph/uplink"},
		{name: "graph bandwidth", h: h, path: "/graph/bandwidth"},
		{name: "target", h: h, path: "/device/router"},
		{name: "status", h: h, path: "/status"},
		{name: "report", h: h, path: "/report"},
		{name: "preflight", h: h, path: "/preflight"},
		{name: "scan", h: h, path: "/device/router/scan"},
		{name: "keys", h: keysH, path: "/keys"},
		{name: "interface", h: ifaceH, path: "/device/192.0.2.20/interface/eth0"},
	}

	for _, page := range pages {
		t.Run(page.name+": shared header, menu, and linked logo", func(t *testing.T) {
			body := mustOK(t, page.h, page.path)
			assertSharedHeader(t, page.path, body)
			if !strings.Contains(body, faviconLink) {
				t.Fatalf("%s missing favicon link", page.path)
			}
			if page.nav != "" {
				want := `href="/` + page.nav + `" class="on" aria-current="page"`
				if !strings.Contains(body, want) {
					t.Fatalf("%s missing active menu %s\n%s", page.path, want, body)
				}
			}
		})
	}

	t.Run("login: shared header, menu, and linked logo", func(t *testing.T) {
		loginH := loginHandler(t)
		res := do(t, loginH, httptest.NewRequest(http.MethodGet, "/login", nil))
		defer func() { _ = res.Body.Close() }()
		body := mustRead(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("login %d %s", res.StatusCode, body)
		}
		assertSharedHeader(t, "/login", body)
		if !strings.Contains(body, faviconLink) {
			t.Fatal("login missing favicon link")
		}
	})
}

func TestHeaderPartialInPageTemplates(t *testing.T) {
	entries, err := fs.ReadDir(assets, "templates")
	if err != nil {
		t.Fatal(err)
	}
	pages := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".html") {
			continue
		}
		raw, err := assets.ReadFile("templates/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if !strings.Contains(body, `{{template "head"`) {
			continue
		}
		pages++
		if !strings.Contains(body, `{{template "header" .}}`) {
			t.Fatalf("%s missing shared header", entry.Name())
		}
		if strings.Contains(body, `src="/static/tug-banner.jpg"`) {
			t.Fatalf("%s still inlines the tug banner", entry.Name())
		}
	}
	if pages == 0 {
		t.Fatal("no HTML page templates")
	}
	header, err := assets.ReadFile("templates/header.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(header), headerLogoLink) || !strings.Contains(string(header), headerBanner) {
		t.Fatal("header partial missing linked logo")
	}
}

func assertSharedHeader(t *testing.T, path, body string) {
	t.Helper()
	for _, part := range []string{
		`<header class="home-head" id="home-head">`,
		`<ol class="status" id="status" aria-label="System status">`,
		`class="status-alerts"`,
		`<nav class="home-menu" id="menu" aria-label="Menu">`,
		`href="/logs"`,
		`href="/config"`,
		`href="/probe"`,
		headerLogoLink,
		headerBanner,
		`alt="Barnacle"`,
	} {
		if !strings.Contains(body, part) {
			t.Fatalf("%s missing %s\n%s", path, part, body)
		}
	}
	statusAt := strings.Index(body, `<ol class="status" id="status"`)
	alertsAt := strings.Index(body, `class="status-alerts"`)
	menuAt := strings.Index(body, `id="menu"`)
	bannerAt := strings.Index(body, headerBanner)
	if statusAt < 0 || alertsAt < 0 || menuAt < 0 || bannerAt < 0 || statusAt >= alertsAt || alertsAt >= menuAt || menuAt >= bannerAt {
		t.Fatalf("%s header order is not status, alerts, menu, logo", path)
	}
	if strings.Count(body, `<ol class="status"`) != 1 {
		t.Fatalf("%s status lists %d", path, strings.Count(body, `<ol class="status"`))
	}
	if strings.Count(body, `id="home-head"`) != 1 {
		t.Fatalf("%s headers %d", path, strings.Count(body, `id="home-head"`))
	}
	clock := between(body, `<li class="status-clock">`, `</li>`)
	if clock == "" {
		t.Fatalf("%s missing status clock\n%s", path, body)
	}
	if strings.Contains(clock, "<a ") || strings.Contains(clock, `href="/alerts"`) || strings.Contains(clock, `href="/status"`) {
		t.Fatalf("%s date and version are still linked\n%s", path, clock)
	}
	if !strings.Contains(body, `<li class="status-alerts"><a href="/status">`) {
		t.Fatalf("%s alerts item is not linked\n%s", path, body)
	}
}

func loginHandler(t *testing.T) http.Handler {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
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
	return f.handler(t)
}
