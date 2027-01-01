// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestEditorCheckMutations(t *testing.T) {
	router := config.Check{
		Name: "router", Kind: config.KindHTTP, Display: config.DisplayStatus, Liveness: true,
		DownAfter: 4, UpAfter: 3, Timeout: "12s",
		URL: "https://203.0.113.5/health", Method: "POST", Status: []int{200, 204},
		FollowRedirects: true, SkipVerify: true,
		Match:    &config.Match{Kind: config.MatchSubstring, Expr: "ok"},
		Slow:     &config.Threshold{Warn: 400, Critical: 900},
		CertDays: &config.CertDays{Warn: 30, Critical: 7},
	}
	resolver := config.Check{
		Name: "resolver", Kind: config.KindDNS, Display: config.DisplayStatus, Liveness: true,
		DownAfter: 5, UpAfter: 4, Timeout: "8s",
		Server: "192.0.2.53", Query: "example.com", Type: "AAAA", Expected: "2001:db8::1",
	}

	t.Run("check: DNS type and expected, HTTP status, match, skipVerify, slow, and cert fields save", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		cfg.SetCheck(resolver)
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=checks"))

		saveForm(t, h, path, token, "/config/check", url.Values{
			"section": {"checks"}, "name": {"resolver"}, "kind": {config.KindDNS},
			"server": {"192.0.2.53"}, "query": {"example.com"},
			"type": {"MX"}, "expected": {"mail.example.com"},
			"display": {config.DisplayStatus}, "liveness": {"1"},
			"downAfter": {"2"}, "upAfter": {"2"}, "timeout": {"6s"},
		})
		saved := mustConfig(t, readFile(t, path))
		got, ok := findCheck(&saved, "resolver")
		if !ok || got.Type != "MX" || got.Expected != "mail.example.com" || got.Timeout != "6s" || got.DownAfter != 2 {
			t.Fatalf("dns %+v", got)
		}

		saveForm(t, h, path, token, "/config/check", url.Values{
			"section": {"checks"}, "name": {"router"}, "kind": {config.KindHTTP},
			"url": {"https://203.0.113.5/ready"}, "method": {"GET"},
			"status": {"200, 204, 301"}, "skipVerify": {"1"}, "follow": {"1"},
			"matchKind": {config.MatchRegex}, "matchExpr": {"ready|ok"},
			"slowWarn": {"250"}, "slowCritical": {"800"},
			"certWarn": {"21"}, "certCritical": {"5"},
			"display": {config.DisplayStatus},
		})
		saved = mustConfig(t, readFile(t, path))
		got, ok = findCheck(&saved, "router")
		if !ok || got.URL != "https://203.0.113.5/ready" || strings.Join(ints(got.Status), ",") != "200,204,301" {
			t.Fatalf("http %+v", got)
		}
		if !got.SkipVerify || got.Match == nil || got.Match.Kind != config.MatchRegex || got.Match.Expr != "ready|ok" {
			t.Fatalf("match %+v", got)
		}
		if got.Slow == nil || got.Slow.Warn != 250 || got.Slow.Critical != 800 {
			t.Fatalf("slow %+v", got.Slow)
		}
		if got.CertDays == nil || got.CertDays.Warn != 21 || got.CertDays.Critical != 5 {
			t.Fatalf("cert %+v", got.CertDays)
		}
	})

	t.Run("check: blank optional HTTP fields keep stored match, slow, cert, and status", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=checks"))
		saveForm(t, h, path, token, "/config/check", url.Values{
			"section": {"checks"}, "name": {"router"}, "kind": {config.KindHTTP},
			"url":    {"https://203.0.113.5/health"},
			"status": {""}, "matchKind": {""}, "matchExpr": {""},
			"slowWarn": {""}, "slowCritical": {""},
			"certWarn": {""}, "certCritical": {""},
			"downAfter": {"0"}, "upAfter": {"0"}, "timeout": {""},
			"skipVerify": {""},
		})
		saved := mustConfig(t, readFile(t, path))
		got, _ := findCheck(&saved, "router")
		if strings.Join(ints(got.Status), ",") != "200,204" || got.Match == nil || got.Match.Expr != "ok" {
			t.Fatalf("kept match/status %+v", got)
		}
		if got.Slow == nil || got.Slow.Warn != 400 || got.CertDays == nil || got.CertDays.Warn != 30 {
			t.Fatalf("kept slow/cert %+v", got)
		}
		if got.DownAfter != 4 || got.UpAfter != 3 || got.Timeout != "12s" || got.SkipVerify {
			t.Fatalf("counts or skipVerify %+v", got)
		}
	})

	t.Run("check: parse errors and invalid values are rejected and leave the file unchanged", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		cfg.SetCheck(resolver)
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=checks"))
		before := readFile(t, path)

		cases := []struct {
			name string
			form url.Values
			want string
		}{
			{
				name: "downAfter",
				form: url.Values{"name": {"router"}, "kind": {config.KindHTTP}, "url": {router.URL}, "downAfter": {"nope"}},
				want: "integer",
			},
			{
				name: "upAfter negative",
				form: url.Values{"name": {"router"}, "kind": {config.KindHTTP}, "url": {router.URL}, "upAfter": {"-1"}},
				want: "negative",
			},
			{
				name: "status",
				form: url.Values{"name": {"router"}, "kind": {config.KindHTTP}, "url": {router.URL}, "status": {"200,ok"}},
				want: "status",
			},
			{
				name: "slow warn",
				form: url.Values{"name": {"router"}, "kind": {config.KindHTTP}, "url": {router.URL}, "slowWarn": {"fast"}, "slowCritical": {"900"}},
				want: "slow warn",
			},
			{
				name: "cert critical",
				form: url.Values{"name": {"router"}, "kind": {config.KindHTTP}, "url": {router.URL}, "certWarn": {"14"}, "certCritical": {"soon"}},
				want: "certDays critical",
			},
			{
				name: "dns type",
				form: url.Values{"name": {"resolver"}, "kind": {config.KindDNS}, "server": {resolver.Server}, "query": {resolver.Query}, "type": {"SOA"}},
				want: "dns type",
			},
			{
				name: "dns expected newline",
				form: url.Values{"name": {"resolver"}, "kind": {config.KindDNS}, "server": {resolver.Server}, "query": {resolver.Query}, "expected": {"bad\nvalue"}},
				want: "dns expected",
			},
			{
				name: "downAfter above max",
				form: url.Values{"name": {"router"}, "kind": {config.KindHTTP}, "url": {router.URL}, "downAfter": {"101"}},
				want: "downAfter",
			},
		}
		for _, tc := range cases {
			tc.form.Set("section", "checks")
			rejectForm(t, h, path, token, "/config/check", tc.form, before, tc.want)
		}
	})

	t.Run("check: rename collision says check, a free name is stored, and a missing orig is rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		cfg.SetCheck(resolver)
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=checks"))
		before := readFile(t, path)

		rejectForm(t, h, path, token, "/config/check", url.Values{
			"section": {"checks"}, "orig_name": {"router"}, "name": {"resolver"},
			"kind": {config.KindHTTP}, "url": {router.URL},
		}, before, `a check named "resolver" already exists`)

		saveForm(t, h, path, token, "/config/check", url.Values{
			"section": {"checks"}, "orig_name": {"  router  "}, "name": {"edge"},
			"kind": {config.KindHTTP}, "url": {router.URL},
		})
		saved := mustConfig(t, readFile(t, path))
		if _, ok := findCheck(&saved, "router"); ok {
			t.Fatal("old check name still present")
		}
		got, ok := findCheck(&saved, "edge")
		if !ok || got.URL != router.URL || got.CertDays == nil || got.CertDays.Warn != 30 {
			t.Fatalf("renamed %+v", got)
		}
		if _, ok := findCheck(&saved, "resolver"); !ok {
			t.Fatal("other check dropped")
		}

		before = readFile(t, path)
		rejectForm(t, h, path, token, "/config/check", url.Values{
			"section": {"checks"}, "orig_name": {"missing"}, "name": {"fresh"},
			"kind": {config.KindDNS}, "server": {"192.0.2.53"}, "query": {"example.com"},
		}, before, `no check named "missing"`)
	})

	t.Run("check: delete removes the check, drops an idle unit, and refuses a graphed unit", func(t *testing.T) {
		off := false
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{
				Address: "192.0.2.60", Ping: &off, DownAfter: 1, UpAfter: 1,
				Checks: []config.Check{{
					Name: "solo", Kind: config.KindHTTP, URL: "https://192.0.2.60/",
					DownAfter: 1, UpAfter: 1, Timeout: "5s", Display: config.DisplayStatus,
				}},
			},
			{
				Name: "graph", Address: "192.0.2.70", Ping: &off, DownAfter: 1, UpAfter: 1,
				Checks: []config.Check{{
					Name: "site", Kind: config.KindHTTP, URL: "https://192.0.2.70/",
					DownAfter: 1, UpAfter: 1, Timeout: "5s", Display: config.DisplayStatus,
				}},
			},
		}
		cfg.SetCheck(config.Check{
			Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
			DownAfter: 1, UpAfter: 1, Timeout: "5s",
		})
		cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "web", Title: "Web", Order: 1,
			Graphs: []config.HomeGraph{{
				Title: "Site", Series: []config.HomeSeries{{Target: "graph", Metric: "http_ok", Check: "site"}},
			}},
		}}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=checks"))
		before := readFile(t, path)

		rejectForm(t, h, path, token, "/config/check/delete", url.Values{
			"section": {"checks"}, "name": {"missing"},
		}, before, `no check named "missing"`)
		rejectForm(t, h, path, token, "/config/check/delete", url.Values{
			"section": {"checks"}, "name": {"site"},
		}, before, "homeGraphs still references")

		saveForm(t, h, path, token, "/config/check/delete", url.Values{
			"section": {"checks"}, "name": {"  admin  "},
		})
		saved := mustConfig(t, readFile(t, path))
		if _, ok := findCheck(&saved, "admin"); ok {
			t.Fatal("admin still present")
		}
		if findTarget(&saved, "gw") == nil {
			t.Fatal("ping target dropped with its last check")
		}

		saveForm(t, h, path, token, "/config/check/delete", url.Values{
			"section": {"checks"}, "name": {"solo"},
		})
		saved = mustConfig(t, readFile(t, path))
		if _, ok := findCheck(&saved, "solo"); ok {
			t.Fatal("solo still present")
		}
		for _, target := range saved.Targets {
			if target.Address == "192.0.2.60" {
				t.Fatalf("idle unit left %+v", target)
			}
		}
	})

	t.Run("check: edit forms show match, cert, status, and DNS expected fields", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{Name: "web", Address: "203.0.113.5", DownAfter: 1, UpAfter: 1},
			{Name: "dns", Address: "192.0.2.53", DownAfter: 1, UpAfter: 1},
		}
		cfg.SetCheck(router)
		cfg.SetCheck(resolver)
		h, _ := editorHandler(t, cfg)

		httpPage := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=web&check=router")))
		for _, want := range []string{
			`name="orig_name" value="router"`,
			`name="status" value="200,204"`,
			`name="matchExpr" value="ok"`,
			`name="slowWarn" value="400"`,
			`name="certWarn" value="30"`,
			`name="certCritical" value="7"`,
			`name="skipVerify" value="1" checked`,
		} {
			if !strings.Contains(httpPage, want) {
				t.Fatalf("http form missing %s\n%s", want, httpPage)
			}
		}

		dnsPage := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=dns&check=resolver")))
		for _, want := range []string{
			`name="expected" value="2001:db8::1"`,
			`<option value="AAAA" selected>AAAA</option>`,
		} {
			if !strings.Contains(dnsPage, want) {
				t.Fatalf("dns form missing %s\n%s", want, dnsPage)
			}
		}

		missing := string(readBody(t, editorGet(t, h, "/config?check=missing")))
		if !strings.Contains(missing, `<option value="dns"`) || strings.Contains(missing, `name="orig_name" value="missing"`) {
			t.Fatalf("missing check form\n%s", missing)
		}
	})
}

func TestEditorRuleMutations(t *testing.T) {
	t.Run("rule: severity and facility save, a second submit replaces, and parse errors are rejected", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config?section=syslog"))

		saveForm(t, h, path, token, "/config/rule", url.Values{
			"section": {"syslog"}, "name": {"disk"}, "host": {"nas"},
			"severity": {"3"}, "facility": {"16"}, "oid": {"1.3.6.1.4.1.1"}, "message": {"full"},
		})
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Rules) != 1 || saved.Rules[0].Name != "disk" || saved.Rules[0].Host != "nas" {
			t.Fatalf("created %+v", saved.Rules)
		}
		if saved.Rules[0].Severity == nil || *saved.Rules[0].Severity != 3 || saved.Rules[0].Facility == nil || *saved.Rules[0].Facility != 16 {
			t.Fatalf("levels %+v", saved.Rules[0])
		}

		saveForm(t, h, path, token, "/config/rule", url.Values{
			"section": {"syslog"}, "name": {"disk"}, "host": {"edge"},
			"severity": {"0"}, "facility": {"0"}, "message": {"down"},
		})
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Rules) != 1 || saved.Rules[0].Host != "edge" || saved.Rules[0].OID != "" || saved.Rules[0].Message != "down" {
			t.Fatalf("replaced %+v", saved.Rules)
		}
		if saved.Rules[0].Severity == nil || *saved.Rules[0].Severity != 0 || saved.Rules[0].Facility == nil || *saved.Rules[0].Facility != 0 {
			t.Fatalf("zero levels %+v", saved.Rules[0])
		}

		before := readFile(t, path)
		rejectForm(t, h, path, token, "/config/rule", url.Values{
			"section": {"syslog"}, "name": {"disk"}, "host": {"nas"}, "severity": {"high"},
		}, before, "rule severity")
		rejectForm(t, h, path, token, "/config/rule", url.Values{
			"section": {"syslog"}, "name": {"disk"}, "host": {"nas"}, "facility": {"-2"},
		}, before, "negative")
		rejectForm(t, h, path, token, "/config/rule", url.Values{
			"section": {"syslog"}, "name": {"disk"}, "host": {"nas"}, "severity": {"8"},
		}, before, "severity")
		rejectForm(t, h, path, token, "/config/rule", url.Values{
			"section": {"syslog"}, "name": {"everything"},
		}, before, "matches everything")
	})

	t.Run("rule: delete drops the named rule and leaves the others", func(t *testing.T) {
		cfg := config.Default()
		sev := 4
		cfg.Rules = []config.Rule{
			{Name: "disk", Host: "nas", Severity: &sev},
			{Name: "link", Host: "gw"},
		}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=syslog"))
		saveForm(t, h, path, token, "/config/rule/delete", url.Values{
			"section": {"syslog"}, "name": {"disk"},
		})
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Rules) != 1 || saved.Rules[0].Name != "link" {
			t.Fatalf("after delete %+v", saved.Rules)
		}

		saveForm(t, h, path, token, "/config/rule/delete", url.Values{
			"section": {"syslog"}, "name": {"missing"},
		})
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Rules) != 1 || saved.Rules[0].Name != "link" {
			t.Fatalf("missing delete %+v", saved.Rules)
		}
	})
}

func TestEditorStarlinkMutations(t *testing.T) {
	t.Run("starlink: create, replace, rename, and delete a dish", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config?section=starlink"))

		saveForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"dish"}, "address": {"10.0.0.2:9200"},
			"sourceIp": {"192.0.2.10"}, "display": {config.DisplayGraph},
			"downAfter": {"4"}, "upAfter": {"3"}, "timeout": {"4s"},
			"statusInterval": {"20s"}, "historyInterval": {"6m"}, "mapInterval": {"2h"},
		})
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Starlink) != 1 || saved.Starlink[0].Name != "dish" || saved.Starlink[0].DownAfter != 4 || saved.Starlink[0].Display != config.DisplayGraph {
			t.Fatalf("created %+v", saved.Starlink)
		}

		saveForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"dish"}, "address": {"10.0.0.3:9200"},
			"sourceIp": {"192.0.2.11"}, "display": {config.DisplayStatus},
		})
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Starlink) != 1 || saved.Starlink[0].Address != "10.0.0.3:9200" || saved.Starlink[0].SourceIP != "192.0.2.11" {
			t.Fatalf("replaced %+v", saved.Starlink)
		}

		saveForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "orig_name": {"dish"}, "name": {"roof"},
			"address": {"10.0.0.3:9200"}, "sourceIp": {"192.0.2.11"},
		})
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Starlink) != 1 || saved.Starlink[0].Name != "roof" {
			t.Fatalf("renamed %+v", saved.Starlink)
		}

		page := string(readBody(t, editorGet(t, h, "/config?starlink=roof")))
		for _, want := range []string{
			`name="orig_name" value="roof"`,
			`name="address" value="10.0.0.3:9200"`,
			`name="sourceIp" value="192.0.2.11"`,
			`Replacing roof.`,
		} {
			if !strings.Contains(page, want) {
				t.Fatalf("starlink form missing %s\n%s", want, page)
			}
		}
		missing := string(readBody(t, editorGet(t, h, "/config?starlink=missing")))
		if !strings.Contains(missing, `value="`+config.DefaultStarlinkAddress+`"`) || strings.Contains(missing, `name="orig_name" value="missing"`) {
			t.Fatalf("missing dish form\n%s", missing)
		}

		saveForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"yard"}, "address": {"10.0.0.4:9200"},
		})
		saveForm(t, h, path, token, "/config/starlink/delete", url.Values{
			"section": {"starlink"}, "name": {"roof"},
		})
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Starlink) != 1 || saved.Starlink[0].Name != "yard" {
			t.Fatalf("deleted %+v", saved.Starlink)
		}
		saveForm(t, h, path, token, "/config/starlink/delete", url.Values{
			"section": {"starlink"}, "name": {"missing"},
		})
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Starlink) != 1 || saved.Starlink[0].Name != "yard" {
			t.Fatalf("missing delete %+v", saved.Starlink)
		}

		cfg := saved
		if err := replaceStarlink(&cfg, "missing", config.StarlinkDish{Name: "fresh"}); err == nil || !strings.Contains(err.Error(), `no starlink dish named "missing"`) {
			t.Fatalf("replace missing %v", err)
		}
	})

	t.Run("starlink: name collisions, missing orig, and parse errors are rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.Host.Enabled = true
		cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1}}
		cfg.SetCheck(config.Check{
			Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
			DownAfter: 1, UpAfter: 1, Timeout: "5s",
		})
		cfg.Starlink = []config.StarlinkDish{
			{Name: "dish", Address: "10.0.0.2:9200", SourceIP: "192.0.2.10", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, Timeout: "5s", StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h"},
			{Name: "yard", Address: "10.0.0.4:9200", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, Timeout: "5s", StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h"},
		}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=starlink"))
		before := readFile(t, path)

		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"gw"}, "address": {"10.0.0.8:9200"},
		}, before, `a target named "gw" already exists`)
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"admin"}, "address": {"10.0.0.8:9200"},
		}, before, `a target named "admin" already exists`)
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {config.HostName}, "address": {"10.0.0.8:9200"},
		}, before, `a target named "host" already exists`)
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "orig_name": {"missing"}, "name": {"fresh"}, "address": {"10.0.0.8:9200"},
		}, before, `no starlink dish named "missing"`)
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "orig_name": {"dish"}, "name": {"yard"}, "address": {"10.0.0.2:9200"},
		}, before, `a target named "yard" already exists`)
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "orig_name": {"dish"}, "name": {"gw"}, "address": {"10.0.0.2:9200"},
		}, before, `a target named "gw" already exists`)
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"fresh"}, "address": {"10.0.0.8:9200"}, "downAfter": {"nope"},
		}, before, "integer")
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"fresh"}, "address": {"10.0.0.8:9200"}, "upAfter": {"-3"},
		}, before, "negative")
		rejectForm(t, h, path, token, "/config/starlink", url.Values{
			"section": {"starlink"}, "name": {"fresh"}, "sourceIp": {"not-an-ip"},
		}, before, "sourceIp")
	})
}

func TestEditorSyslogAndMutationCSRF(t *testing.T) {
	t.Run("syslog: enable, change ports, keep omitted ports, and reject a bad listen address", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config?section=syslog"))

		saveForm(t, h, path, token, "/config/syslog", url.Values{
			"section": {"syslog"}, "enabled": {"1"}, "udp": {"127.0.0.1:1514"}, "tcp": {"127.0.0.1:1514"},
		})
		saved := mustConfig(t, readFile(t, path))
		if !saved.Syslog.On() || saved.Syslog.UDP != "127.0.0.1:1514" || saved.Syslog.TCP != "127.0.0.1:1514" {
			t.Fatalf("saved %+v", saved.Syslog)
		}

		saveForm(t, h, path, token, "/config/syslog", url.Values{
			"section": {"syslog"}, "enabled": {"1"},
		})
		saved = mustConfig(t, readFile(t, path))
		if saved.Syslog.UDP != "127.0.0.1:1514" || saved.Syslog.TCP != "127.0.0.1:1514" {
			t.Fatalf("omitted ports %+v", saved.Syslog)
		}

		saveForm(t, h, path, token, "/config/syslog", url.Values{
			"section": {"syslog"}, "udp": {":1515"}, "tcp": {":1515"},
		})
		saved = mustConfig(t, readFile(t, path))
		if saved.Syslog.On() || saved.Syslog.UDP != ":1515" {
			t.Fatalf("disabled %+v", saved.Syslog)
		}

		before := readFile(t, path)
		rejectForm(t, h, path, token, "/config/syslog", url.Values{
			"section": {"syslog"}, "enabled": {"1"}, "udp": {"nope"}, "tcp": {":1515"},
		}, before, "syslog.udp")
	})

	t.Run("mutations: check, rule, syslog, and Starlink posts require a matching CSRF token", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(config.Check{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"})
		cfg.Rules = []config.Rule{{Name: "disk", Host: "nas"}}
		cfg.Starlink = []config.StarlinkDish{{Name: "dish", Address: "10.0.0.2:9200"}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		before := readFile(t, path)

		posts := []struct {
			path string
			form url.Values
		}{
			{"/config/check", url.Values{"name": {"admin"}, "kind": {config.KindHTTP}, "url": {"https://192.0.2.1/admin"}}},
			{"/config/check/delete", url.Values{"name": {"admin"}}},
			{"/config/rule", url.Values{"name": {"disk"}, "host": {"nas"}}},
			{"/config/rule/delete", url.Values{"name": {"disk"}}},
			{"/config/syslog", url.Values{"enabled": {"1"}, "udp": {":514"}, "tcp": {":514"}}},
			{"/config/starlink", url.Values{"name": {"dish"}, "address": {"10.0.0.2:9200"}}},
			{"/config/starlink/delete", url.Values{"name": {"dish"}}},
		}
		for _, post := range posts {
			denied := postFormCookie(t, h, post.path, token, post.form)
			body := string(readBody(t, denied))
			if denied.StatusCode != http.StatusForbidden || !strings.Contains(body, errCSRF.Error()) {
				t.Fatalf("%s missing csrf %d %s", post.path, denied.StatusCode, body)
			}
			bad := url.Values{}
			for k, v := range post.form {
				bad[k] = v
			}
			bad.Set("csrf", "dddddddddddddddddddddddddddddddd")
			wrong := postFormCookie(t, h, post.path, token, bad)
			wrongBody := string(readBody(t, wrong))
			if wrong.StatusCode != http.StatusForbidden || !strings.Contains(wrongBody, errCSRF.Error()) {
				t.Fatalf("%s bad csrf %d %s", post.path, wrong.StatusCode, wrongBody)
			}
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("csrf failure wrote the config")
		}
	})
}

func saveForm(t *testing.T, h http.Handler, path, token, route string, form url.Values) {
	t.Helper()
	form = copyForm(form)
	form.Set("csrf", token)
	res := postFormCookie(t, h, route, token, form)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("%s save %d %s", route, res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()
	if _, err := config.Unmarshal(readFile(t, path)); err != nil {
		t.Fatalf("%s saved invalid config: %v", route, err)
	}
}

func rejectForm(t *testing.T, h http.Handler, path, token, route string, form url.Values, before []byte, want string) {
	t.Helper()
	form = copyForm(form)
	form.Set("csrf", token)
	res := postFormCookie(t, h, route, token, form)
	body := html.UnescapeString(string(readBody(t, res)))
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, want) {
		t.Fatalf("%s reject %d want %q in %s", route, res.StatusCode, want, body)
	}
	if !bytes.Equal(before, readFile(t, path)) {
		t.Fatalf("%s reject wrote the config", route)
	}
}

func copyForm(form url.Values) url.Values {
	out := make(url.Values, len(form)+1)
	for k, v := range form {
		out[k] = append([]string(nil), v...)
	}
	return out
}
