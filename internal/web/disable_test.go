// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestDisableTarget(t *testing.T) {
	now := wireNow()

	t.Run("home: each target has a disable checkbox and a disabled light is grey", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.target("nas", "192.0.2.12")
		f.cfg.Targets[1].Disabled = true
		f.sample(t, "router", now, 0)
		f.sample(t, "nas", now, 1)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `class="light light-green"`) {
			t.Fatalf("active light\n%s", body)
		}
		if !strings.Contains(body, `class="light light-disabled"`) || !strings.Contains(body, "checks disabled") {
			t.Fatalf("disabled light\n%s", body)
		}
		if strings.Count(body, `class="disable-check"`) != 2 {
			t.Fatalf("checkboxes\n%s", body)
		}
		if !strings.Contains(body, `action="/device/192.0.2.10/disabled"`) || !strings.Contains(body, `action="/device/192.0.2.12/disabled"`) {
			t.Fatalf("toggle actions\n%s", body)
		}
		if !strings.Contains(body, `name="csrf"`) {
			t.Fatalf("csrf\n%s", body)
		}
		nas := between(body, `href="/device/192.0.2.12"`, `</form>`)
		if !strings.Contains(nas, `name="disabled" value="1" checked`) {
			t.Fatalf("disabled checkbox\n%s", nas)
		}
		router := between(body, `href="/device/192.0.2.10"`, `</form>`)
		if strings.Contains(router, `name="disabled" value="1" checked`) {
			t.Fatalf("active checkbox checked\n%s", router)
		}
	})

	t.Run("detail: the target page shows the disable checkbox", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("nas", "192.0.2.12")
		f.cfg.Targets[0].Disabled = true
		body := mustOK(t, f.handler(t), "/device/192.0.2.12")
		if !strings.Contains(body, `class="target-head light-disabled"`) {
			t.Fatalf("disabled header\n%s", body)
		}
		if !strings.Contains(body, `action="/device/192.0.2.12/disabled"`) {
			t.Fatalf("toggle\n%s", body)
		}
		if !strings.Contains(body, `name="disabled" value="1" checked`) {
			t.Fatalf("checked\n%s", body)
		}
		if !strings.Contains(body, `name="csrf"`) {
			t.Fatalf("csrf\n%s", body)
		}
	})

	t.Run("toggle: POST without CSRF is refused and a valid token disables then re-enables", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("nas", "192.0.2.12")
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		denied := postFormCookie(t, h, "/device/192.0.2.12/disabled", token, url.Values{
			"csrf": {"ffffffffffffffffffffffffffffffff"}, "disabled": {"1"}, "next": {"/"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		missing := postFormCookie(t, h, "/device/192.0.2.12/disabled", token, url.Values{
			"disabled": {"1"}, "next": {"/"},
		})
		if missing.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf %d %s", missing.StatusCode, readBody(t, missing))
		}
		off := postFormCookie(t, h, "/device/192.0.2.12/disabled", token, url.Values{
			"csrf": {token}, "disabled": {"0", "1"}, "next": {"/"},
		})
		if off.StatusCode != http.StatusSeeOther || off.Header.Get("Location") != "/" {
			t.Fatalf("disable %d %s", off.StatusCode, off.Header.Get("Location"))
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(saved), `"disabled": true`) {
			t.Fatalf("config\n%s", saved)
		}
		home := mustOK(t, h, "/")
		if !strings.Contains(home, `class="light light-disabled"`) {
			t.Fatalf("home after disable\n%s", home)
		}
		on := postFormCookie(t, h, "/device/nas/disabled", token, url.Values{
			"csrf": {token}, "disabled": {"0"}, "next": {"/device/192.0.2.12"},
		})
		if on.StatusCode != http.StatusSeeOther || on.Header.Get("Location") != "/device/192.0.2.12" {
			t.Fatalf("enable %d %s", on.StatusCode, on.Header.Get("Location"))
		}
		saved, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(saved), `"disabled"`) {
			t.Fatalf("disabled stayed\n%s", saved)
		}
	})

	t.Run("toggle: a hostname target can be disabled by name and by resolved IP", func(t *testing.T) {
		f := newFixture(t, now)
		f.resolve = func(context.Context, string) (string, error) {
			return "192.0.2.50", nil
		}
		f.cfg.Targets = append(f.cfg.Targets, config.Target{Name: "gw", Address: "gateway.example", DownAfter: 1, UpAfter: 1})
		path := saveConfig(t, f.cfg)
		h := hostnameSaveHandler(t, f, path)
		token := csrfFromGET(t, h, "/")
		off := postFormCookie(t, h, "/device/gw/disabled", token, url.Values{
			"csrf": {token}, "disabled": {"1"}, "next": {"/"},
		})
		if off.StatusCode != http.StatusSeeOther {
			t.Fatalf("by name %d %s", off.StatusCode, readBody(t, off))
		}
		page := mustOK(t, h, "/device/192.0.2.50")
		if !strings.Contains(page, `name="disabled" value="1" checked`) {
			t.Fatalf("resolved IP page\n%s", page)
		}
		on := postFormCookie(t, h, "/device/192.0.2.50/disabled", token, url.Values{
			"csrf": {token}, "disabled": {"0"}, "next": {"/device/gw"},
		})
		if on.StatusCode != http.StatusSeeOther || on.Header.Get("Location") != "/device/gw" {
			t.Fatalf("by ip %d %s", on.StatusCode, on.Header.Get("Location"))
		}
	})

	t.Run("editor: saving a target keeps disabled and the form can clear it", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "nas", Address: "192.0.2.12", Display: config.DisplayStatus,
			DownAfter: 3, UpAfter: 2, Disabled: true,
		}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=nas"))
		keep := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "section": {"targets"}, "orig_name": {"nas"}, "name": {"nas"}, "address": {"192.0.2.12"},
			"display": {"status"}, "pingSet": {"1"}, "ping": {"1"},
		})
		if keep.StatusCode != http.StatusSeeOther {
			t.Fatalf("keep %d %s", keep.StatusCode, readBody(t, keep))
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(saved), `"disabled": true`) {
			t.Fatalf("edit dropped disabled\n%s", saved)
		}
		token = csrfOf(t, editorGet(t, h, "/config?section=targets&edit=nas"))
		clear := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "section": {"targets"}, "orig_name": {"nas"}, "name": {"nas"}, "address": {"192.0.2.12"},
			"display": {"status"}, "pingSet": {"1"}, "ping": {"1"}, "disabledSet": {"1"},
		})
		if clear.StatusCode != http.StatusSeeOther {
			t.Fatalf("clear %d %s", clear.StatusCode, readBody(t, clear))
		}
		saved, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(saved), `"disabled"`) {
			t.Fatalf("form did not clear disabled\n%s", saved)
		}
	})
}

func hostnameSaveHandler(t *testing.T, f *fixture, path string) http.Handler {
	t.Helper()
	loc, err := timefmt.LoadZone(f.cfg.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store:      f.store,
		Config:     f.cfg,
		Clock:      f.clk,
		Location:   loc,
		Auth:       f.authn,
		ConfigPath: path,
		Resolve:    f.resolve,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range f.cfg.Targets {
		srv.targetKey(target.Address)
	}
	return srv.Handler()
}
