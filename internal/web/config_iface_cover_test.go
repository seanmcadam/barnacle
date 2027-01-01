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
	"github.com/seanmcadam/barnacle/internal/probe"
)

func TestToggleTargetIfaceRejects(t *testing.T) {
	h, path := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
	scanTarget(t, h)
	token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
	before := readFile(t, path)

	reject := func(form url.Values, want string) {
		t.Helper()
		form.Set("csrf", token)
		res := postFormCookie(t, h, "/config/target/interface?section=targets&edit=gateway", token, form)
		body := html.UnescapeString(string(readBody(t, res)))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Fatalf("reject %d %s want %q", res.StatusCode, body, want)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("rejected toggle wrote the file")
		}
	}

	reject(url.Values{"iface": {"eth0"}, "enable": {"1"}}, "missing target")
	reject(url.Values{"name": {"gateway"}, "iface": {""}, "enable": {"1"}}, "interface")
	reject(url.Values{"name": {"gateway"}, "iface": {"eth 0"}, "enable": {"1"}}, "interface")
	reject(url.Values{"name": {"gateway"}, "iface": {"../eth0"}, "enable": {"1"}}, "interface")
	reject(url.Values{"name": {"missing"}, "iface": {"eth0"}, "enable": {"1"}}, `no target named "missing"`)
	reject(url.Values{"name": {"gateway"}, "iface": {"wan0"}, "enable": {"1"}}, `interface "wan0" is not on this target`)
}

func TestEnableTargetIfaceFirstSNMP(t *testing.T) {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
	}}
	tr := ifaceScanTransport()
	tr.Agent.Version = ""
	tr.Agent.Community = ""
	tr.Agent.Port = 0
	h, path := ifaceEditor(t, cfg, tr)

	token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
	before := readFile(t, path)
	early := postFormCookie(t, h, "/config/target/interface", token, url.Values{
		"csrf": {token}, "name": {"gateway"}, "iface": {"eth0"}, "enable": {"1"},
	})
	earlyBody := string(readBody(t, early))
	if early.StatusCode != http.StatusBadRequest || !strings.Contains(earlyBody, "not on this target") {
		t.Fatalf("enable before scan %d %s", early.StatusCode, earlyBody)
	}
	if !bytes.Equal(before, readFile(t, path)) {
		t.Fatal("enable before scan wrote the file")
	}

	scanTarget(t, h)
	token = csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
	res := postFormCookie(t, h, "/config/target/interface", token, url.Values{
		"csrf": {token}, "name": {"gateway"}, "iface": {"eth0"}, "enable": {"1"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("first snmp %d %s", res.StatusCode, readBody(t, res))
	}
	saved := mustConfig(t, readFile(t, path))
	got := saved.Targets[0].SNMP
	if got == nil || got.Version != config.SNMPV2c || got.Community != "public" || got.Port != config.DefaultSNMPPort {
		t.Fatalf("defaults %+v", got)
	}
	if len(got.Interfaces) != 1 || got.Interfaces[0].Name != "eth0" || got.Interfaces[0].Index != 1 {
		t.Fatalf("interfaces %+v", got.Interfaces)
	}

	again := postFormCookie(t, h, "/config/target/interface", token, url.Values{
		"csrf": {token}, "name": {"gateway"}, "iface": {"eth0"}, "enable": {"1"},
	})
	if again.StatusCode != http.StatusSeeOther {
		t.Fatalf("already on %d %s", again.StatusCode, readBody(t, again))
	}
	saved = mustConfig(t, readFile(t, path))
	if len(saved.Targets[0].SNMP.Interfaces) != 1 {
		t.Fatalf("duplicate enable %+v", saved.Targets[0].SNMP.Interfaces)
	}
}

func TestSNMPFromScan(t *testing.T) {
	if _, err := snmpFromScan(nil); err == nil || !strings.Contains(err.Error(), "scan this target") {
		t.Fatalf("nil facts %v", err)
	}
	got, err := snmpFromScan(&probe.SNMPFacts{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != config.SNMPV2c || got.Port != config.DefaultSNMPPort || got.Community != "public" {
		t.Fatalf("defaults %+v", got)
	}
	v3, err := snmpFromScan(&probe.SNMPFacts{
		Port: 1161, Version: config.SNMPV3, User: "monitor",
		AuthProtocol: "SHA", AuthPass: "auth-pass", PrivProtocol: "AES", PrivPass: "priv-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if v3.Version != config.SNMPV3 || v3.Port != 1161 || v3.User != "monitor" || v3.Community != "" {
		t.Fatalf("v3 %+v", v3)
	}
}

func TestScanIfaceRowsEmptySNMP(t *testing.T) {
	cfg := ifaceTargetConfig()
	tr := ifaceScanTransport()
	tr.Agent.Interfaces = nil
	tr.Agent.Indexes = nil
	h, _ := ifaceEditor(t, cfg, tr)
	scanTarget(t, h)
	page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=gateway")))
	if strings.Contains(page, `id="scan-ifaces"`) {
		t.Fatalf("empty scan listed interfaces\n%s", page)
	}
}

func TestEnableTargetIfaceNeedsScanFacts(t *testing.T) {
	target := config.Target{Name: "gateway", Address: "192.0.2.1"}
	if err := enableTargetIface(&target, nil, "eth0"); err == nil || !strings.Contains(err.Error(), "scan this target") {
		t.Fatalf("nil facts %v", err)
	}
	if ifaceScanLabel(nil, "eth0") != "" {
		t.Fatal("nil facts produced a label")
	}
	if ifaceDisplay("", "eth0") != "eth0" {
		t.Fatal("empty label should fall back to the name")
	}
	snmpCfg := &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1}}}
	if got := ifaceIndex(snmpCfg, &probe.SNMPFacts{Interfaces: []string{"eth0"}, Indexes: []int{1}}, "eth0"); got != 0 {
		t.Fatalf("duplicate index %d", got)
	}
	if got := ifaceIndex(&config.SNMP{}, &probe.SNMPFacts{Interfaces: []string{"eth0"}, Indexes: []int{7}}, "eth0"); got != 7 {
		t.Fatalf("scan index %d", got)
	}
}

func TestDisableUnknownIfaceIsNoop(t *testing.T) {
	cfg := ifaceTargetConfig()
	cfg.Targets[0].SNMP.Interfaces = append(cfg.Targets[0].SNMP.Interfaces, config.Interface{Name: "lo", Index: 2})
	target := cloneToggleTarget(cfg.Targets[0])
	if err := disableTargetIface(&target, "wan0"); err != nil {
		t.Fatal(err)
	}
	if len(target.SNMP.Interfaces) != 2 {
		t.Fatalf("noop %+v", target.SNMP.Interfaces)
	}
	plain := config.Target{Name: "gw", Address: "192.0.2.1"}
	if err := disableTargetIface(&plain, "eth0"); err != nil {
		t.Fatal(err)
	}
}
