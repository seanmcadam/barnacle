// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestSecretsNotRendered(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1",
		SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "s3cret-comm", Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	on := true
	cfg.Traps.Enabled = &on
	cfg.Traps.Community = "trap-secret"
	cfg.Traps.User = "trapops"
	cfg.Traps.AuthProtocol = "SHA256"
	cfg.Traps.AuthPass = "auth-secret"
	cfg.Traps.PrivProtocol = "AES"
	cfg.Traps.PrivPass = "priv-secret"
	h, _ := editorHandler(t, cfg)

	target := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=gw")))
	for _, secret := range []string{"s3cret-comm"} {
		if strings.Contains(target, secret) {
			t.Fatalf("target editor leaked %q\n%s", secret, target)
		}
	}
	if !strings.Contains(target, "Leave blank to keep existing") {
		t.Fatalf("missing keep placeholder\n%s", target)
	}

	traps := string(readBody(t, editorGet(t, h, "/config?section=syslog")))
	for _, secret := range []string{"trap-secret", "auth-secret", "priv-secret"} {
		if strings.Contains(traps, secret) {
			t.Fatalf("traps editor leaked %q\n%s", secret, traps)
		}
	}
}

func TestBlankSecretKeepsExisting(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1",
		SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "s3cret-comm", Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	on := true
	cfg.Traps.Enabled = &on
	cfg.Traps.Community = "trap-secret"
	h, path := editorHandler(t, cfg)
	token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gw"))
	saveTarget(t, h, token, url.Values{
		"orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
		"snmp": {"1"}, "snmpVersion": {"2c"}, "community": {""}, "iface": {"eth0"},
	})
	got := mustConfig(t, readFile(t, path))
	if got.Targets[0].SNMP == nil || got.Targets[0].SNMP.Community != "s3cret-comm" {
		t.Fatalf("community %+v", got.Targets[0].SNMP)
	}

	token = csrfOf(t, editorGet(t, h, "/config?section=syslog"))
	res := postFormCookie(t, h, "/config/traps", token, url.Values{
		"csrf": {token}, "section": {"syslog"}, "enabled": {"1"}, "listen": {":162"},
		"community": {""},
	})
	if res.StatusCode != http.StatusSeeOther && res.StatusCode != http.StatusOK {
		t.Fatalf("traps save %d %s", res.StatusCode, readBody(t, res))
	}
	got = mustConfig(t, readFile(t, path))
	if got.Traps.Community != "trap-secret" {
		t.Fatalf("trap community %q", got.Traps.Community)
	}
}

func TestConfigDownloadNoStore(t *testing.T) {
	h, _ := editorHandler(t, config.Default())
	res := editorGet(t, h, "/config/download")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
}

func TestProbeBlocksMetadataAndListen(t *testing.T) {
	h, _ := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{})
	token := csrfOf(t, editorGet(t, h, "/probe"))
	for _, host := range []string{"169.254.169.254", "127.0.0.1"} {
		res := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {host}})
		body := string(readBody(t, res))
		if res.StatusCode == http.StatusOK && strings.Contains(body, "Ping "+host) {
			t.Fatalf("probe of %s succeeded\n%s", host, body)
		}
	}
}

func TestProbeAllowCIDRs(t *testing.T) {
	cfg := config.Default()
	cfg.Probe.AllowCIDRs = []string{"192.0.2.0/24"}
	h, _ := editorHandlerOpt(t, cfg, nil, &fake.Transport{})
	token := csrfOf(t, editorGet(t, h, "/probe"))
	res := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"198.51.100.10"}})
	body := string(readBody(t, res))
	if strings.Contains(body, "Ping 198.51.100.10") {
		t.Fatalf("probe outside allowCidrs succeeded\n%s", body)
	}
}

func TestQueryRangeCaps(t *testing.T) {
	f := newFixture(t, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	h := f.handler(t)
	q := url.Values{}
	q.Set("query", "up")
	q.Set("start", "0")
	q.Set("end", "40000000")
	q.Set("step", "1")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/query_range?"+q.Encode(), nil)
	res := do(t, h, req)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d %s", res.StatusCode, readBody(t, res))
	}
}

func TestLogsUsesTail(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	var events []model.LogEvent
	for i := 0; i < 250; i++ {
		events = append(events, model.LogEvent{
			Time: now.Add(-time.Duration(250-i) * time.Second), Host: "pi", Severity: 6,
			Message: "msg",
		})
	}
	events[249].Message = "newest-line"
	if err := f.store.AppendLogs(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/logs")
	if !strings.Contains(body, "newest-line") {
		t.Fatalf("missing newest log\n%s", body)
	}
}

func TestFormBodyLimit(t *testing.T) {
	h, _ := editorHandler(t, config.Default())
	token := csrfOf(t, editorGet(t, h, "/keys"))
	big := strings.Repeat("a", maxFormBytes+10)
	req := httptest.NewRequest(http.MethodPost, "/keys", strings.NewReader("csrf="+token+"&id="+big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	res := do(t, h, req)
	if res.StatusCode == http.StatusOK {
		t.Fatal("oversized form was accepted")
	}
}

func TestCSRFConstantTimeRejectsMismatch(t *testing.T) {
	h, _ := editorHandler(t, config.Default())
	token := csrfOf(t, editorGet(t, h, "/"))
	res := postFormCookie(t, h, "/graph/renderer", token, url.Values{
		"csrf": {"ffffffffffffffffffffffffffffffff"}, "renderer": {"native"}, "next": {"/"},
	})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestSecureCookiesConfig(t *testing.T) {
	cfg := config.Default()
	cfg.SecureCookies = true
	h, _ := editorHandler(t, cfg)
	res := editorGet(t, h, "/")
	var csrf *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == csrfCookie {
			csrf = c
		}
	}
	if csrf == nil || !csrf.Secure {
		t.Fatalf("csrf cookie %+v", csrf)
	}
}

func TestGrafanaRedirectNotFollowed(t *testing.T) {
	followed := false
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(dst.Close)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dst.URL+"/api/health", http.StatusFound)
	}))
	t.Cleanup(src.Close)
	err := httpReachable(context.Background(), src.URL)
	if err == nil {
		t.Fatal("redirecting grafana health check succeeded")
	}
	if followed {
		t.Fatal("grafana health check followed a redirect")
	}
}

func TestMD5SaveWarning(t *testing.T) {
	cfg := config.Default()
	on := true
	cfg.Traps.Enabled = &on
	cfg.Traps.User = "trapops"
	cfg.Traps.AuthProtocol = "MD5"
	cfg.Traps.AuthPass = "example-auth"
	h, _ := editorHandler(t, cfg)
	token := csrfOf(t, editorGet(t, h, "/config?section=syslog"))
	res := postFormCookie(t, h, "/config/traps", token, url.Values{
		"csrf": {token}, "section": {"syslog"}, "enabled": {"1"}, "listen": {":162"},
		"user": {"trapops"}, "authProtocol": {"MD5"}, "authPass": {""},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d %s", res.StatusCode, readBody(t, res))
	}
	page := editorGet(t, h, "/config?section=syslog")
	body, _ := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if !strings.Contains(string(body), "deprecated") {
		t.Fatalf("missing deprecation warning\n%s", body)
	}
}

func TestFrameOptionsDeny(t *testing.T) {
	t.Run("headers: X-Frame-Options DENY is sent with CSP frame-ancestors none", func(t *testing.T) {
		f := newFixture(t, time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
		h := f.handler(t)
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/", nil))
		defer func() { _ = res.Body.Close() }()
		if got := res.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("X-Frame-Options %q", got)
		}
		csp := res.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("csp %q", csp)
		}
	})
}
