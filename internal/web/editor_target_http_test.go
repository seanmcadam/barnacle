// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	gossh "golang.org/x/crypto/ssh"
)

func TestEditorTargetHTTP(t *testing.T) {
	t.Run("editor: target patch validation rejects unknown, duplicate, and invalid fields", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{
			{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{Name: "nas", Address: "192.0.2.2", DownAfter: 1, UpAfter: 1},
		}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets"))
		before := readFile(t, path)

		unknown := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"missing"}, "name": {"missing"}, "address": {"192.0.2.9"},
		})
		unknownBody := string(readBody(t, unknown))
		if unknown.StatusCode != http.StatusBadRequest || !strings.Contains(unknownBody, "no target named") || !strings.Contains(unknownBody, "missing") {
			t.Fatalf("unknown %d %s", unknown.StatusCode, unknownBody)
		}

		dup := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"nas"}, "address": {"192.0.2.1"},
		})
		dupBody := string(readBody(t, dup))
		if dup.StatusCode != http.StatusBadRequest || !strings.Contains(dupBody, "already exists") || !strings.Contains(dupBody, "nas") {
			t.Fatalf("duplicate %d %s", dup.StatusCode, dupBody)
		}

		renamed := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus},
		})
		if renamed.StatusCode != http.StatusSeeOther && renamed.StatusCode != http.StatusOK {
			t.Fatalf("rename %d %s", renamed.StatusCode, readBody(t, renamed))
		}
		_ = renamed.Body.Close()
		got := mustConfig(t, readFile(t, path))
		if findTarget(&got, "gateway") == nil || findTarget(&got, "gw") != nil {
			t.Fatalf("rename stored %+v", got.Targets)
		}

		badDown := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"downAfter": {"nope"},
		})
		if badDown.StatusCode != http.StatusBadRequest {
			t.Fatalf("downAfter %d %s", badDown.StatusCode, readBody(t, badDown))
		}
		_ = badDown.Body.Close()

		badUp := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"upAfter": {"-1"},
		})
		if badUp.StatusCode != http.StatusBadRequest {
			t.Fatalf("upAfter %d %s", badUp.StatusCode, readBody(t, badUp))
		}
		_ = badUp.Body.Close()

		badLatency := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"latencyWarn": {"x"}, "latencyCritical": {"10"},
		})
		if badLatency.StatusCode != http.StatusBadRequest {
			t.Fatalf("latency %d %s", badLatency.StatusCode, readBody(t, badLatency))
		}
		_ = badLatency.Body.Close()

		badLoss := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"lossWarn": {"x"},
		})
		if badLoss.StatusCode != http.StatusBadRequest {
			t.Fatalf("loss %d %s", badLoss.StatusCode, readBody(t, badLoss))
		}
		_ = badLoss.Body.Close()

		badUnreach := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"unreachableWarn": {"x"},
		})
		if badUnreach.StatusCode != http.StatusBadRequest {
			t.Fatalf("unreachable %d %s", badUnreach.StatusCode, readBody(t, badUnreach))
		}
		_ = badUnreach.Body.Close()

		_ = before
	})

	t.Run("editor: ping, home graphs, SNMP, and SSH fields round-trip through the form", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 3, UpAfter: 2,
			Display:       config.DisplayStatus,
			UplinkMetrics: []string{config.UplinkMin, config.UplinkMax},
			Unreachable:   &config.Threshold{Warn: 0.5, Critical: 1},
			SNMP: &config.SNMP{
				Version: config.SNMPV2c, Community: "public", Port: 161, Timeout: "2s", Retries: 1,
				Interfaces: []config.Interface{{
					Name: "eth0", Label: "WAN", Index: 7, Metrics: []string{config.IfaceIn},
					Bandwidth: &config.Threshold{Warn: 10, Critical: 20},
					Errors:    &config.Threshold{Warn: 1, Critical: 2},
				}},
			},
			SSH: &config.SSH{
				User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
				HostKey: editorTestPin(t), Timeout: "30s",
				SMART: &config.SMART{Enabled: true, Interval: "6h", Temperature: &config.Threshold{Warn: 40, Critical: 55}},
			},
		}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?edit=gw"))

		saved := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus},
			"pingSet": {"1"}, "ping": {"0"},
			"disabledSet":   {"1"},
			"homeGraphsSet": {"1"},
			"downAfter":     {"4"}, "upAfter": {"3"},
			"latencyWarn": {"10"}, "latencyCritical": {"20"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {config.SNMPV2c},
			"snmpPort": {"1161"}, "snmpTimeout": {"3s"}, "snmpRetries": {"2"},
			"iface": {"eth0", ""}, "ifaceLabel": {"Office WAN"}, "ifaceIndex": {"7"},
			"ifaceIn": {"eth0"}, "ifaceOut": {"eth0"},
			"sshSet": {"1"}, "ssh": {"1"}, "sshUser": {"monitor"}, "keyId": {"pi"}, "profile": {config.ProfileLinux},
			"sshPort": {"2222"}, "sshTimeout": {"20s"},
			"smart": {"1"}, "smartInterval": {"2h"},
		})
		if saved.StatusCode != http.StatusSeeOther && saved.StatusCode != http.StatusOK {
			t.Fatalf("save %d %s", saved.StatusCode, readBody(t, saved))
		}
		_ = saved.Body.Close()
		got := mustConfig(t, readFile(t, path)).Targets[0]
		if got.Pinged() {
			t.Fatal("ping stayed on")
		}
		if got.HomeUplink == nil || *got.HomeUplink || got.HomeBandwidth == nil || *got.HomeBandwidth {
			t.Fatalf("home graphs %+v %+v", got.HomeUplink, got.HomeBandwidth)
		}
		if got.DownAfter != 4 || got.UpAfter != 3 {
			t.Fatalf("after %+v", got)
		}
		if got.SNMP == nil || got.SNMP.Community != "public" || got.SNMP.Timeout != "3s" || got.SNMP.Retries != 2 || got.SNMP.Port != 1161 {
			t.Fatalf("snmp %+v", got.SNMP)
		}
		if len(got.SNMP.Interfaces) != 1 || got.SNMP.Interfaces[0].Label != "Office WAN" {
			t.Fatalf("iface %+v", got.SNMP.Interfaces)
		}
		if got.SSH == nil || got.SSH.User != "monitor" || got.SSH.Timeout != "20s" || got.SSH.Port != 2222 || got.SSH.HostKey == "" {
			t.Fatalf("ssh %+v", got.SSH)
		}
		if got.SSH.SMART == nil || got.SSH.SMART.Interval != "2h" || got.SSH.SMART.Temperature == nil || got.SSH.SMART.Temperature.Critical != 55 {
			t.Fatalf("smart %+v", got.SSH.SMART)
		}
		if strings.Join(got.UplinkMetrics, ",") != "min,max" {
			t.Fatalf("uplink %v", got.UplinkMetrics)
		}

		keptSSH := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus},
			"sshSet":  {"1"}, "ssh": {"1"}, "sshUser": {"monitor"}, "keyId": {"pi"}, "profile": {config.ProfileLinux},
		})
		if keptSSH.StatusCode != http.StatusSeeOther && keptSSH.StatusCode != http.StatusOK {
			t.Fatalf("keep ssh %d %s", keptSSH.StatusCode, readBody(t, keptSSH))
		}
		_ = keptSSH.Body.Close()
		sshKept := mustConfig(t, readFile(t, path)).Targets[0].SSH
		if sshKept == nil || sshKept.Timeout != "20s" || sshKept.Port != 2222 || sshKept.HostKey == "" || sshKept.SMART == nil || sshKept.SMART.Interval != "2h" {
			t.Fatalf("kept ssh %+v", sshKept)
		}

		keepPing := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
			"display": {config.DisplayGraph},
		})
		if keepPing.StatusCode != http.StatusSeeOther && keepPing.StatusCode != http.StatusOK {
			t.Fatalf("keep %d %s", keepPing.StatusCode, readBody(t, keepPing))
		}
		_ = keepPing.Body.Close()
		kept := mustConfig(t, readFile(t, path)).Targets[0]
		if kept.Pinged() || kept.SNMP == nil || kept.SSH == nil {
			t.Fatalf("omitted sections dropped %+v", kept)
		}
		if strings.Join(kept.UplinkMetrics, ",") != "avg,loss" {
			t.Fatalf("graph default uplink %v", kept.UplinkMetrics)
		}
	})

	t.Run("editor: invalid SNMP and SSH form values are rejected", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1"}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets"))
		before := readFile(t, path)

		cases := []url.Values{
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "snmpPort": {"nope"}},
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "snmpRetries": {"nope"}},
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "iface": {"eth0"}, "ifaceIndex": {"nope"}},
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "iface": {"eth0"}, "bandwidthWarn": {"x"}},
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "iface": {"eth0"}, "errorsWarn": {"x"}},
			{"csrf": {token}, "name": {"switch"}, "address": {"192.0.2.8"}, "sshSet": {"1"}, "ssh": {"1"}, "sshUser": {"barnacle"}, "keyId": {"pi"}},
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "sshSet": {"1"}, "ssh": {"1"}, "sshUser": {"barnacle"}, "sshPort": {"nope"}, "orig_name": {"gw"}},
			{"csrf": {token}, "name": {"gw"}, "address": {"192.0.2.1"}, "sshSet": {"1"}, "ssh": {"1"}, "sshUser": {"barnacle"}, "smart": {"1"}, "temperatureWarn": {"x"}, "orig_name": {"gw"}},
			{"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {config.SNMPV2c}, "iface": {"eth0"}, "ifaceLabel": {"wan\n0"}},
			{"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"}, "snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {config.SNMPV2c}, "iface": {"eth0"}, "ifaceLabel": {strings.Repeat("a", config.MaxIfaceLabel+1)}},
		}
		for i, form := range cases {
			res := postFormCookie(t, h, "/config/target", token, form)
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("case %d status %d %s", i, res.StatusCode, readBody(t, res))
			}
			_ = res.Body.Close()
		}
		if string(readFile(t, path)) != string(before) && mustConfig(t, readFile(t, path)).Targets[0].SNMP != nil {
			got := mustConfig(t, readFile(t, path))
			if got.Targets[0].SNMP != nil || got.Targets[0].SSH != nil {
				t.Fatalf("invalid form wrote %+v", got.Targets[0])
			}
		}
	})

	t.Run("editor: homeGraphs block a rename that drops the series, and a matching rename is kept", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{
			{Name: "gw", Address: "192.0.2.1"},
			{Name: "nas", Address: "192.0.2.2"},
		}
		cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "main", Title: "Main",
			Graphs: []config.HomeGraph{{
				Title: "Latency",
				Series: []config.HomeSeries{
					{Target: "gw", Metric: "ping_rtt_avg_ms"},
					{Target: "192.0.2.1", Metric: "ping_rtt_avg_ms"},
				},
			}},
		}}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?edit=gw"))
		rename := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"gateway"}, "address": {"192.0.2.1"},
		})
		body := string(readBody(t, rename))
		if rename.StatusCode != http.StatusBadRequest || !strings.Contains(body, "homeGraphs") {
			t.Fatalf("rename %d %s", rename.StatusCode, body)
		}
		if findTargetName(t, path, "gw") == "" {
			t.Fatal("blocked rename changed the name")
		}

		same := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus},
		})
		if same.StatusCode != http.StatusSeeOther && same.StatusCode != http.StatusOK {
			t.Fatalf("same name %d %s", same.StatusCode, readBody(t, same))
		}
		_ = same.Body.Close()

		del := postFormCookie(t, h, "/config/target/delete", token, url.Values{
			"csrf": {token}, "name": {"gw"},
		})
		delBody := string(readBody(t, del))
		if del.StatusCode != http.StatusBadRequest || !strings.Contains(delBody, "homeGraphs") {
			t.Fatalf("delete %d %s", del.StatusCode, delBody)
		}

		missing := postFormCookie(t, h, "/config/target/delete", token, url.Values{
			"csrf": {token}, "name": {"missing"},
		})
		if missing.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing delete %d %s", missing.StatusCode, readBody(t, missing))
		}
		_ = missing.Body.Close()
	})

	t.Run("editor: API target patch keeps omitted ping, checks, disabled, and home graphs", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		off := false
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", Ping: &off, Disabled: true,
			HomeUplink: &off, HomeBandwidth: &off,
			Checks: []config.Check{{Name: "web", Kind: config.KindHTTP, URL: "http://192.0.2.1/"}},
		}}
		h, path := editorHandler(t, cfg)
		noHeader := httptest.NewRequest(http.MethodPost, "/api/config/target", strings.NewReader(`{"name":"gw","address":"192.0.2.1"}`))
		noHeader.Header.Set("Content-Type", "application/json")
		denied := do(t, h, noHeader)
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("api csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		_ = denied.Body.Close()

		bad := apiTargetJSON(t, h, "/api/config/target", `{`)
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad json %d %s", bad.StatusCode, readBody(t, bad))
		}
		_ = bad.Body.Close()

		ok := apiTargetJSON(t, h, "/api/config/target", `{"name":"gw","address":"192.0.2.1"}`)
		if ok.StatusCode != http.StatusOK {
			t.Fatalf("patch %d %s", ok.StatusCode, readBody(t, ok))
		}
		_ = ok.Body.Close()
		got := mustConfig(t, readFile(t, path)).Targets[0]
		if got.Pinged() || !got.Disabled || got.HomeUplink == nil || *got.HomeUplink || len(got.Checks) != 1 {
			t.Fatalf("kept fields %+v", got)
		}

		created := apiTargetJSON(t, h, "/api/config/target", `{"name":"edge","address":"192.0.2.3"}`)
		if created.StatusCode != http.StatusOK {
			t.Fatalf("create %d %s", created.StatusCode, readBody(t, created))
		}
		_ = created.Body.Close()
		if findTargetName(t, path, "edge") == "" {
			t.Fatal("api create missing")
		}
	})
}

func apiTargetJSON(t *testing.T, h http.Handler, path, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Barnacle-Request", "1")
	return do(t, h, req)
}

func editorTestPin(t *testing.T) string {
	t.Helper()
	return gossh.FingerprintSHA256(installHostKey(t))
}

func TestSeriesMatches(t *testing.T) {
	target := config.Target{Name: "gw", Address: "192.0.2.1"}
	if seriesMatches(target, "") || seriesMatches(target, "not-an-ip") {
		t.Fatal("empty or unknown ref matched")
	}
	if !seriesMatches(target, "gw") || !seriesMatches(target, "192.0.2.1") || !seriesMatches(target, "192.0.2.1") {
		t.Fatal("name or address missed")
	}
	if seriesMatches(config.Target{Name: "host", Address: "gw.example"}, "192.0.2.1") {
		t.Fatal("hostname matched an unrelated IP")
	}
}

func findTargetName(t *testing.T, path, name string) string {
	t.Helper()
	cfg := mustConfig(t, readFile(t, path))
	if target := findTarget(&cfg, name); target != nil {
		return target.ScheduleName()
	}
	return ""
}
