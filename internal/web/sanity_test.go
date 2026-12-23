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
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestUISanity(t *testing.T) {
	t.Run("config: negative integers are rejected instead of falling back to defaults", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config"))
		cases := []struct {
			path string
			form url.Values
		}{
			{"/config/general", url.Values{"csrf": {token}, "section": {"general"}, "grafanaOrg": {"-1"}, "pingCount": {"5"}}},
			{"/config/general", url.Values{"csrf": {token}, "section": {"general"}, "pingCount": {"-3"}}},
			{"/config/target", url.Values{"csrf": {token}, "section": {"targets"}, "name": {"gw"}, "address": {"192.0.2.1"}, "downAfter": {"-1"}}},
			{"/config/target", url.Values{"csrf": {token}, "section": {"targets"}, "name": {"gw"}, "address": {"192.0.2.1"}, "upAfter": {"-2"}}},
			{"/config/target", url.Values{"csrf": {token}, "section": {"targets"}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmp": {"1"}, "snmpPort": {"-1"}, "community": {"public"}, "iface": {"eth0"}}},
			{"/config/target", url.Values{"csrf": {token}, "section": {"targets"}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmp": {"1"}, "snmpRetries": {"-1"}, "community": {"public"}, "iface": {"eth0"}}},
		}
		for _, tc := range cases {
			res := postFormCookie(t, h, tc.path, token, tc.form)
			body := readBody(t, res)
			if res.StatusCode != http.StatusBadRequest || !bytes.Contains(body, []byte("negative")) {
				t.Fatalf("%s %v: %d %s", tc.path, tc.form, res.StatusCode, body)
			}
		}
	})

	t.Run("config: a short password is rejected and a blank password keeps the hash", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config?section=auth"))
		short := postFormCookie(t, h, "/config/auth", token, url.Values{
			"csrf": {token}, "section": {"auth"}, "mode": {"local"},
			"user": {"ada"}, "password": {"pw"}, "hash": {""},
		})
		if short.StatusCode != http.StatusBadRequest || !bytes.Contains(readBody(t, short), []byte("password must be")) {
			t.Fatalf("short password %d %s", short.StatusCode, readBody(t, short))
		}
		ok := postFormCookie(t, h, "/config/auth", token, url.Values{
			"csrf": {token}, "section": {"auth"}, "mode": {"local"},
			"user": {"ada"}, "password": {"longenough"}, "hash": {""},
		})
		if ok.StatusCode != http.StatusSeeOther && ok.StatusCode != http.StatusOK {
			t.Fatalf("save password %d %s", ok.StatusCode, readBody(t, ok))
		}
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Auth.Users) != 1 || saved.Auth.Users[0].PasswordHash == "" {
			t.Fatalf("users %+v", saved.Auth.Users)
		}
		keep := postFormCookie(t, h, "/config/auth", token, url.Values{
			"csrf": {token}, "section": {"auth"}, "mode": {"local"},
			"user": {"ada"}, "password": {""}, "hash": {saved.Auth.Users[0].PasswordHash},
		})
		if keep.StatusCode != http.StatusSeeOther && keep.StatusCode != http.StatusOK {
			t.Fatalf("keep hash %d %s", keep.StatusCode, readBody(t, keep))
		}
	})

	t.Run("config: include-keys rejects a short passphrase", func(t *testing.T) {
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		keys := mem.New()
		mat, err := keystore.Generate("barnacle")
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.Put("pi", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		h, _ := editorHandlerKeys(t, cfg, keys)
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := postFormCookie(t, h, "/config/export", token, url.Values{
			"include": {"1"}, "csrf": {token}, "passphrase": {"short"},
		})
		if res.StatusCode != http.StatusBadRequest || !bytes.Contains(readBody(t, res), []byte("passphrase must be")) {
			t.Fatalf("short passphrase %d %s", res.StatusCode, readBody(t, res))
		}
	})

	t.Run("probe: invalid IP-shaped hosts are rejected before dialing", func(t *testing.T) {
		h, _ := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{})
		token := csrfOf(t, editorGet(t, h, "/probe"))
		res := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"999.1.1.1"}})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "999.1.1.1") {
			t.Fatalf("probe %d %s", res.StatusCode, body)
		}
		ok := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"switch250"}})
		if ok.StatusCode != http.StatusOK {
			t.Fatalf("hostname probe %d %s", ok.StatusCode, readBody(t, ok))
		}
	})

	t.Run("preflight: invalid address, name, user, and port are rejected before dialing", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/preflight"))
		cases := []url.Values{
			{"csrf": {token}, "name": {"pc"}, "address": {"999.1.1.1"}, "port": {"22"}, "user": {"barnacle"}, "keyId": {"pi"}},
			{"csrf": {token}, "name": {"bad name"}, "address": {"192.0.2.20"}, "port": {"22"}, "user": {"barnacle"}, "keyId": {"pi"}},
			{"csrf": {token}, "name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"}, "user": {"bad user"}, "keyId": {"pi"}},
			{"csrf": {token}, "name": {"pc"}, "address": {"192.0.2.20"}, "port": {"0"}, "user": {"barnacle"}, "keyId": {"pi"}},
			{"csrf": {token}, "name": {"pc"}, "address": {"192.0.2.20"}, "port": {"65536"}, "user": {"barnacle"}, "keyId": {"pi"}},
		}
		for _, form := range cases {
			res := postFormCookie(t, h, "/preflight", token, form)
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("preflight %v: %d %s", form, res.StatusCode, readBody(t, res))
			}
		}
	})

	t.Run("keys: comment and export passphrase are checked", func(t *testing.T) {
		cfg := config.Default()
		keys := mem.New()
		h, _ := editorHandlerKeys(t, cfg, keys)
		token := csrfOf(t, editorGet(t, h, "/keys"))
		badComment := postFormCookie(t, h, "/keys", token, url.Values{
			"csrf": {token}, "id": {"pi"}, "comment": {"bad\ncomment"},
		})
		if badComment.StatusCode != http.StatusBadRequest {
			t.Fatalf("comment %d %s", badComment.StatusCode, readBody(t, badComment))
		}
		req := httptest.NewRequest(http.MethodPost, "/api/keys/export", strings.NewReader(url.Values{
			"csrf": {token}, "passphrase": {"short"},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Barnacle-Request", "1")
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		short := do(t, h, req)
		if short.StatusCode != http.StatusBadRequest || !bytes.Contains(readBody(t, short), []byte("passphrase must be")) {
			t.Fatalf("export passphrase %d %s", short.StatusCode, readBody(t, short))
		}
	})

	t.Run("config: enum fields render as selects and keep the current value", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1",
			SNMP: &config.SNMP{
				Version: config.SNMPV3, User: "ops",
				AuthProtocol: "SHA256", AuthPass: "example-auth",
				PrivProtocol: "AES", PrivPass: "example-priv",
				Interfaces: []config.Interface{{Name: "eth0"}},
			},
		}}
		cfg.SetCheck(config.Check{Name: "site", Kind: config.KindHTTP, URL: "https://192.0.2.1/", Method: "HEAD"})
		cfg.Traps.User = "trap"
		cfg.Traps.AuthProtocol = "SHA"
		cfg.Traps.AuthPass = "example-auth"
		h, _ := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?edit=gw")))
		for _, want := range []string{
			`<select name="authProtocol">`,
			`<option value="SHA256" selected>SHA256</option>`,
			`<select name="privProtocol">`,
			`<option value="AES" selected>AES</option>`,
			`<select name="method">`,
			`<select name="matchKind">`,
			`<select name="type">`,
		} {
			if !strings.Contains(page, want) {
				t.Fatalf("missing %s\n%s", want, page)
			}
		}
		checkPage := string(readBody(t, editorGet(t, h, "/config?edit=gw&check=site")))
		if !strings.Contains(checkPage, `<option value="HEAD" selected>HEAD</option>`) {
			t.Fatalf("method select\n%s", checkPage)
		}
		traps := string(readBody(t, editorGet(t, h, "/config?section=syslog")))
		if !strings.Contains(traps, `<option value="SHA" selected>SHA</option>`) {
			t.Fatalf("traps select\n%s", traps)
		}
	})
}
