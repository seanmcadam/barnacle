// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestSNMPDiscover(t *testing.T) {
	t.Run("editor: the add form leaves the interface blank and shows SNMP Discover", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		page := string(readBody(t, editorGet(t, h, "/config?section=targets")))
		if strings.Contains(page, `name="iface" value="eth0"`) {
			t.Fatalf("placeholder eth0 still prefilled\n%s", page)
		}
		if !strings.Contains(page, `formaction="/config/target/snmp-discover"`) || !strings.Contains(page, ">SNMP Discover</button>") {
			t.Fatalf("discover button missing\n%s", page)
		}
		if !strings.Contains(page, `name="iface" value=""`) {
			t.Fatalf("blank interface row missing\n%s", page)
		}
	})

	t.Run("editor: SNMP Discover populates discovered interfaces and removes eth0", func(t *testing.T) {
		cfg := discoverTargetConfig()
		h, path := editorHandlerOpt(t, cfg, nil, discoverSwitchTransport())
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"}, "community": {""},
			"iface": {"eth0"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("discover %d %s", res.StatusCode, readBody(t, res))
		}
		if res.Header.Get("Location") != "/config?section=targets&edit=switch250" {
			t.Fatalf("redirect %q", res.Header.Get("Location"))
		}
		page := followConfig(t, h, token, res)
		if !strings.Contains(page, "Discovered 3 SNMP interfaces.") || !strings.Contains(page, "Removed 1 extraneous interface.") {
			t.Fatalf("notice missing\n%s", page)
		}
		if strings.Contains(page, `name="iface" value="eth0"`) {
			t.Fatalf("eth0 still on the form\n%s", page)
		}
		for _, name := range []string{"GigabitEthernet1", "GigabitEthernet2", "GigabitEthernet3"} {
			if !strings.Contains(page, `name="iface" value="`+name+`"`) {
				t.Fatalf("missing %s\n%s", name, page)
			}
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0].SNMP
		if got == nil || ifaceNamed(got.Interfaces, "eth0") {
			t.Fatalf("saved %+v", got)
		}
		if len(got.Interfaces) != 3 || got.Interfaces[0].Name != "GigabitEthernet1" || got.Interfaces[0].Index != 1 {
			t.Fatalf("interfaces %+v", got.Interfaces)
		}
		if got.Community != "s3cret-scan" {
			t.Fatalf("community %q", got.Community)
		}
	})

	t.Run("editor: SNMP Discover keeps metrics and thresholds on names that still exist", func(t *testing.T) {
		cfg := discoverTargetConfig()
		cfg.Targets[0].SNMP.Interfaces = []config.Interface{
			{Name: "eth0", Index: 9},
			{
				Name: "GigabitEthernet1", Index: 1,
				Metrics:   []string{config.IfaceIn, config.IfaceOut},
				Bandwidth: &config.Threshold{Warn: 10, Critical: 20},
				Errors:    &config.Threshold{Warn: 1, Critical: 2},
			},
		}
		h, path := editorHandlerOpt(t, cfg, nil, discoverSwitchTransport())
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("discover %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0].SNMP.Interfaces
		if len(got) != 3 || got[0].Name != "GigabitEthernet1" {
			t.Fatalf("interfaces %+v", got)
		}
		if strings.Join(got[0].Metrics, ",") != "in,out" {
			t.Fatalf("metrics %+v", got[0])
		}
		if got[0].Bandwidth == nil || got[0].Bandwidth.Warn != 10 || got[0].Bandwidth.Critical != 20 {
			t.Fatalf("bandwidth %+v", got[0].Bandwidth)
		}
		if got[0].Errors == nil || got[0].Errors.Warn != 1 || got[0].Errors.Critical != 2 {
			t.Fatalf("errors %+v", got[0].Errors)
		}
		if ifaceNamed(got, "eth0") {
			t.Fatalf("eth0 kept %+v", got)
		}
		if got[1].Name != "GigabitEthernet2" || len(got[1].Metrics) != 0 {
			t.Fatalf("new iface %+v", got[1])
		}
	})

	t.Run("editor: SNMP Discover uses credentials filled in the form", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{
			Name: "switch250", Address: "192.0.2.250", DownAfter: 1, UpAfter: 1,
		}}
		tr := &credDiscoverTransport{Transport: *discoverSwitchTransport(), want: "lab-comm"}
		h, path := editorHandlerOpt(t, cfg, nil, tr)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"}, "community": {"lab-comm"},
			"iface": {""},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("discover %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0].SNMP
		if got == nil || got.Community != "lab-comm" || len(got.Interfaces) != 3 {
			t.Fatalf("saved %+v", got)
		}
		if tr.got != "lab-comm" {
			t.Fatalf("walk community %q", tr.got)
		}
	})

	t.Run("editor: SNMP Discover failure keeps the saved interfaces and shows the error", func(t *testing.T) {
		cfg := discoverTargetConfig()
		tr := discoverSwitchTransport()
		tr.AgentErr = errors.New("snmp timeout")
		h, path := editorHandlerOpt(t, cfg, nil, tr)
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"},
			"iface": {"eth0"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "snmp discover:") || !strings.Contains(body, "snmp timeout") {
			t.Fatalf("error %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "Replacing switch250.") || !strings.Contains(body, `name="iface" value="eth0"`) {
			t.Fatalf("error left the edit screen\n%s", body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("failed discover wrote the file")
		}
	})

	t.Run("editor: SNMP Discover rejects a missing CSRF token", func(t *testing.T) {
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, discoverSwitchTransport())
		before := readFile(t, path)
		denied := postFormCookie(t, h, "/config/target/snmp-discover", "bad", url.Values{
			"csrf": {"bad"}, "orig_name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "community": {"s3cret-scan"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("csrf failure wrote the file")
		}
	})
}

func TestMergeDiscoveredIfaces(t *testing.T) {
	prev := []config.Interface{
		{Name: "eth0", Index: 9, Metrics: []string{config.IfaceIn}},
		{Name: "GigabitEthernet1", Index: 1, Bandwidth: &config.Threshold{Warn: 5, Critical: 9}},
	}
	got, removed := mergeDiscoveredIfaces(prev, []snmp.Iface{
		{Name: "GigabitEthernet1", Index: 1},
		{Name: "GigabitEthernet2", Index: 2},
	})
	if removed != 1 || len(got) != 2 || got[0].Name != "GigabitEthernet1" || got[1].Name != "GigabitEthernet2" {
		t.Fatalf("merge %+v removed %d", got, removed)
	}
	if got[0].Bandwidth == nil || got[0].Bandwidth.Critical != 9 {
		t.Fatalf("kept %+v", got[0])
	}
}

func discoverTargetConfig() config.Config {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{{
		Name: "switch250", Address: "192.0.2.250", DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{
			Version: config.SNMPV2c, Community: "s3cret-scan", Timeout: "5s",
			Interfaces: []config.Interface{{Name: "eth0"}},
		},
	}}
	return cfg
}

func discoverSwitchTransport() *fake.Transport {
	return &fake.Transport{
		Agent: probe.SNMPFacts{
			SysDescr:   "lab switch",
			Interfaces: []string{"GigabitEthernet1", "GigabitEthernet2", "GigabitEthernet3"},
			Indexes:    []int{1, 2, 3},
			Port:       161, Version: config.SNMPV2c, Community: "s3cret-scan",
		},
	}
}

type credDiscoverTransport struct {
	fake.Transport
	want string
	got  string
}

func (t *credDiscoverTransport) SNMP(ctx context.Context, host string, port int, cfg config.Config) (probe.SNMPFacts, error) {
	for _, target := range cfg.Targets {
		if target.SNMP != nil && (target.Address == host || target.ScheduleName() == "switch250") {
			t.got = target.SNMP.Community
			break
		}
	}
	if t.want != "" && t.got != t.want {
		return probe.SNMPFacts{}, errors.New("wrong community")
	}
	return t.Transport.SNMP(ctx, host, port, cfg)
}
