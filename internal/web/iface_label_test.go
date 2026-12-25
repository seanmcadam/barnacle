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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestScanIfacesPeplink(t *testing.T) {
	got := scanIfaces(peplinkFacts())
	if len(got) != 7 {
		t.Fatalf("scanIfaces dropped interfaces: %+v", got)
	}
	want := []snmp.Iface{
		{Name: "WAN-VLAN11-Primary-Starlink", Index: 2, Label: "WAN - VLAN11 - Primary Starlink"},
		{Name: "Cellular-T-Mobile", Index: 3, Label: "Cellular (T-Mobile)"},
		{Name: "Wi-Fi-WAN-on-2.4-GHz", Index: 4, Label: "Wi-Fi WAN on 2.4 GHz"},
		{Name: "Wi-Fi-WAN-on-5-GHz", Index: 5, Label: "Wi-Fi WAN on 5 GHz"},
		{Name: "VA-TUN-1-VA-DEFAULT-VA-TUN", Index: 6, Label: "VA-TUN (1 - VA-DEFAULT) - VA-TUN"},
		{Name: "OH-TUN-1-OH-DEFAULT-OHIO-SF", Index: 7, Label: "OH-TUN (1 - OH-DEFAULT) - OHIO-SF"},
		{Name: "eth0", Index: 1},
	}
	for i, item := range want {
		if got[i] != item {
			t.Fatalf("iface %d = %+v, want %+v", i, got[i], item)
		}
		if err := config.ValidIface(got[i].Name); err != nil {
			t.Fatalf("name %q: %v", got[i].Name, err)
		}
	}
}

func TestScanIfacesCollisionAndDown(t *testing.T) {
	got := scanIfaces(probe.SNMPFacts{
		Interfaces: []string{"WAN (A)", "WAN A", "Cellular (T-Mobile)"},
		Indexes:    []int{11, 12, 13},
	})
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if got[0].Name != "WAN-A" || got[1].Name != "WAN-A-2" || got[2].Name != "Cellular-T-Mobile" {
		t.Fatalf("collision %+v", got)
	}
	if got[2].Index != 13 || got[2].Label != "Cellular (T-Mobile)" {
		t.Fatalf("down iface %+v", got[2])
	}
}

func TestSNMPDiscoverPeplinkLabels(t *testing.T) {
	cfg := discoverTargetConfig()
	h, path := editorHandlerOpt(t, cfg, nil, peplinkTransport())
	token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
	res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
		"csrf": {token}, "section": {configSectionTargets},
		"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
		"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"},
		"iface": {"eth0"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("discover %d %s", res.StatusCode, readBody(t, res))
	}
	page := followConfig(t, h, token, res)
	if !strings.Contains(page, "Discovered 7 SNMP interfaces.") {
		t.Fatalf("notice missing\n%s", page)
	}
	for _, part := range []string{
		`name="iface" value="WAN-VLAN11-Primary-Starlink"`,
		`name="ifaceLabel" value="WAN - VLAN11 - Primary Starlink"`,
		`name="iface" value="Cellular-T-Mobile"`,
		`name="ifaceLabel" value="Cellular (T-Mobile)"`,
		`name="ifaceLabel" value="Wi-Fi WAN on 2.4 GHz"`,
		`name="ifaceLabel" value="VA-TUN (1 - VA-DEFAULT) - VA-TUN"`,
	} {
		if !strings.Contains(page, part) {
			t.Fatalf("missing %q\n%s", part, page)
		}
	}
	saved := mustConfig(t, readFile(t, path))
	got := saved.Targets[0].SNMP.Interfaces
	if len(got) != 7 {
		t.Fatalf("saved %+v", got)
	}
	if got[0].Name != "WAN-VLAN11-Primary-Starlink" || got[0].Label != "WAN - VLAN11 - Primary Starlink" || got[0].Index != 2 {
		t.Fatalf("first %+v", got[0])
	}
	raw := string(readFile(t, path))
	if !strings.Contains(raw, `"label": "Cellular (T-Mobile)"`) {
		t.Fatalf("pretty JSON missing label\n%s", raw)
	}
	if strings.Contains(raw, `"name": "Cellular (T-Mobile)"`) {
		t.Fatalf("raw device name stored as identifier\n%s", raw)
	}

	saved.Targets[0].SNMP.Interfaces[1].Label = "Office LTE"
	saved.Targets[0].SNMP.Interfaces[1].Bandwidth = &config.Threshold{Warn: 4, Critical: 8}
	h2, path2 := editorHandlerOpt(t, saved, nil, peplinkTransport())
	token2 := csrfOf(t, editorGet(t, h2, "/config?section=targets&edit=switch250"))
	res = postFormCookie(t, h2, "/config/target/snmp-discover", token2, url.Values{
		"csrf": {token2}, "section": {configSectionTargets},
		"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
		"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"},
	})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("rediscover %d %s", res.StatusCode, readBody(t, res))
	}
	again := mustConfig(t, readFile(t, path2))
	ifaces := again.Targets[0].SNMP.Interfaces
	if len(ifaces) != 7 {
		t.Fatalf("rediscover %+v", ifaces)
	}
	if ifaces[0].Name != got[0].Name || ifaces[0].Label != got[0].Label || ifaces[0].Index != got[0].Index {
		t.Fatalf("rediscover changed identity %+v", ifaces[0])
	}
	if ifaces[1].Label != "Office LTE" || ifaces[1].Bandwidth == nil || ifaces[1].Bandwidth.Critical != 8 {
		t.Fatalf("rediscover wiped label or threshold %+v", ifaces[1])
	}
}

func TestMergeDiscoveredIfacesKeepsLabelAndIndex(t *testing.T) {
	prev := []config.Interface{
		{
			Name: "WAN-VLAN11-Primary-Starlink", Index: 2,
			Label:     "Office Starlink",
			Metrics:   []string{config.IfaceIn, config.IfaceOut},
			Bandwidth: &config.Threshold{Warn: 5, Critical: 9},
		},
		{Name: "legacy-wan", Index: 3, Label: "Cellular (T-Mobile)", Metrics: []string{config.IfaceIn}},
	}
	got, removed := mergeDiscoveredIfaces(prev, []snmp.Iface{
		{Name: "WAN-VLAN11-Primary-Starlink", Index: 2, Label: "WAN - VLAN11 - Primary Starlink"},
		{Name: "Cellular-T-Mobile", Index: 3, Label: "Cellular (T-Mobile)"},
		{Name: "eth0", Index: 1},
	})
	if removed != 0 || len(got) != 3 {
		t.Fatalf("merge %+v removed %d", got, removed)
	}
	if got[0].Label != "Office Starlink" || got[0].Bandwidth == nil || got[0].Bandwidth.Critical != 9 {
		t.Fatalf("custom label or threshold lost %+v", got[0])
	}
	if got[1].Name != "legacy-wan" || got[1].Label != "Cellular (T-Mobile)" || strings.Join(got[1].Metrics, ",") != "in" {
		t.Fatalf("index match lost stored key %+v", got[1])
	}
	if got[2].Name != "eth0" || got[2].Label != "" {
		t.Fatalf("new iface %+v", got[2])
	}
}

func TestConfigSaveKeepsIfaceLabel(t *testing.T) {
	cfg := discoverTargetConfig()
	cfg.Targets[0].SNMP.Interfaces = []config.Interface{{
		Name: "Cellular-T-Mobile", Label: "Cellular (T-Mobile)", Index: 3,
		Metrics: []string{config.IfaceIn, config.IfaceOut},
	}}
	h, path := editorHandler(t, cfg)
	token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
	saveTarget(t, h, token, url.Values{
		"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
		"snmp": {"1"}, "snmpVersion": {"2c"},
		"iface": {"Cellular-T-Mobile"}, "ifaceLabel": {"Office LTE"},
		"ifaceIndex": {"3"}, "ifaceIn": {"Cellular-T-Mobile"}, "ifaceOut": {"Cellular-T-Mobile"},
	})
	saved := mustConfig(t, readFile(t, path))
	iface := saved.Targets[0].SNMP.Interfaces[0]
	if iface.Name != "Cellular-T-Mobile" || iface.Label != "Office LTE" || iface.Index != 3 {
		t.Fatalf("saved %+v", iface)
	}
	page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=switch250")))
	if !strings.Contains(page, `name="ifaceLabel" value="Office LTE"`) {
		t.Fatalf("edited label missing from form\n%s", page)
	}
}

func TestIfaceLabelDisplay(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.Targets = []config.Target{{
		Name: "peplink", Address: "192.0.2.30", DownAfter: 1, UpAfter: 1,
		Display: config.DisplayGraph,
		SNMP: &config.SNMP{Interfaces: []config.Interface{{
			Name: "Cellular-T-Mobile", Label: "Cellular (T-Mobile)", Index: 3,
			Metrics: []string{config.IfaceIn, config.IfaceOut},
		}}},
	}}
	f.sample(t, "peplink", now, 0)
	appendIfaceSamples(t, f, "192.0.2.30", "Cellular-T-Mobile", now)
	h := f.handler(t)

	device := mustOK(t, h, "/device/192.0.2.30")
	ifaces := between(device, "<h2>Interfaces</h2>", "<section")
	if !strings.Contains(ifaces, ">Cellular (T-Mobile)<") {
		t.Fatalf("device page hid label\n%s", ifaces)
	}
	if !strings.Contains(ifaces, `href="/device/192.0.2.30/interface/Cellular-T-Mobile"`) {
		t.Fatalf("device page lost identifier href\n%s", ifaces)
	}

	page := mustOK(t, h, "/device/192.0.2.30/interface/Cellular-T-Mobile")
	if !strings.Contains(page, "<h1>Cellular (T-Mobile)</h1>") {
		t.Fatalf("interface page hid label\n%s", page)
	}
	if !strings.Contains(page, `interface="Cellular-T-Mobile"`) && !strings.Contains(page, `interface=&#34;Cellular-T-Mobile&#34;`) {
		t.Fatalf("interface query lost identifier\n%s", page)
	}

	home := mustOK(t, h, "/")
	if !strings.Contains(home, "Cellular (T-Mobile)") {
		t.Fatalf("home legend hid label\n%s", home)
	}
	if strings.Contains(home, `interface="Cellular (T-Mobile)"`) {
		t.Fatalf("home query used the label as the series key\n%s", home)
	}
}

func TestScanPeplinkRatesAndLabels(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Name = "peplink"
	f.cfg.Targets[0].Address = "192.0.2.30"
	f.cfg.Targets[0].SNMP.Interfaces = []config.Interface{{Name: "eth0", Index: 1}}
	f.transport = peplinkTransport()
	h := f.handler(t)
	csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.30/scan"))
	scanned := postFormCookie(t, h, "/device/192.0.2.30/scan", csrf, url.Values{"csrf": {csrf}})
	body := string(readBody(t, scanned))
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, body)
	}
	if !strings.Contains(body, "Cellular (T-Mobile)") || !strings.Contains(body, "WAN - VLAN11 - Primary Starlink") {
		t.Fatalf("scan results hid labels\n%s", body)
	}
	series := snmp.Series(model.MetricIfInOctets, "192.0.2.30", "Cellular-T-Mobile")
	got, err := f.store.QuerySamples(context.Background(), series, f.now.Add(-time.Minute), f.now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("sanitized series missing %+v", got)
	}

	page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=peplink")))
	table := between(page, `id="scan-ifaces"`, "</table>")
	if !strings.Contains(table, "Cellular (T-Mobile)") {
		t.Fatalf("scan table hid label\n%s", table)
	}
	if !strings.Contains(table, `name="iface" value="Cellular-T-Mobile"`) {
		t.Fatalf("scan table lost identifier\n%s", table)
	}
}

func peplinkFacts() probe.SNMPFacts {
	return probe.SNMPFacts{
		SysDescr: "Peplink MAX BR1 Pro 5G",
		Interfaces: []string{
			"WAN - VLAN11 - Primary Starlink",
			"Cellular (T-Mobile)",
			"Wi-Fi WAN on 2.4 GHz",
			"Wi-Fi WAN on 5 GHz",
			"VA-TUN (1 - VA-DEFAULT) - VA-TUN",
			"OH-TUN (1 - OH-DEFAULT) - OHIO-SF",
			"eth0",
		},
		Indexes: []int{2, 3, 4, 5, 6, 7, 1},
		Port:    161, Version: config.SNMPV2c, Community: "s3cret-scan",
	}
}

func peplinkTransport() *fake.Transport {
	facts := peplinkFacts()
	snap := func(n uint64) []snmp.IfaceCounters {
		out := make([]snmp.IfaceCounters, 0, len(facts.Interfaces))
		for i, name := range facts.Interfaces {
			out = append(out, snmp.IfaceCounters{
				Name: name, Index: facts.Indexes[i],
				InOctets: n + uint64(i)*100, OutOctets: n + uint64(i)*50,
				InWidth: 64, OutWidth: 64, InErrors: n / 100, OutErrors: n / 200,
				HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
			})
		}
		return out
	}
	return &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 4},
		UDP:   map[int]bool{161: true},
		Agent: facts,
		CounterSnaps: [][]snmp.IfaceCounters{
			snap(1000),
			snap(3000),
		},
	}
}
