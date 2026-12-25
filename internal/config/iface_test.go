// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"strings"
	"testing"
)

func TestValidIface(t *testing.T) {
	ok := []string{
		"eth0",
		"GigabitEthernet1/0/1",
		"TenGigabitEthernet1/1/4",
		"Ethernet1/1",
		"eth0.100",
		"ge-0/0/0.0",
		"vlan:10",
		"Port-channel1",
		"veth0@if12",
		"Bundle-Ether100.4094",
		strings.Repeat("a", MaxIfaceName),
	}
	for _, name := range ok {
		if err := ValidIface(name); err != nil {
			t.Errorf("ValidIface(%q) = %v", name, err)
		}
	}
	bad := []string{
		"",
		"../eth0",
		"/eth0",
		"eth0/",
		"eth0//1",
		"eth 0",
		`eth"0`,
		"eth0=1",
		"eth0,1",
		"eth{0}",
		`eth0\1`,
		"eth0?",
		"eth0#1",
		"eth0%1",
		".",
		"..",
		"foo/./bar",
		"foo/../bar",
		strings.Repeat("a", MaxIfaceName+1),
	}
	for _, name := range bad {
		if err := ValidIface(name); err == nil {
			t.Errorf("ValidIface(%q) accepted", name)
		}
	}
}

func TestSNMPInterfaceNames(t *testing.T) {
	for _, name := range []string{"GigabitEthernet1/0/1", "ge-0/0/0.0", "vlan:10"} {
		cfg := snmpIfaceConfig(name)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatalf("%s marshal: %v", name, err)
		}
		loaded, err := Unmarshal(data)
		if err != nil {
			t.Fatalf("%s unmarshal: %v", name, err)
		}
		if loaded.Targets[0].SNMP.Interfaces[0].Name != name {
			t.Fatalf("saved %q", loaded.Targets[0].SNMP.Interfaces[0].Name)
		}
	}
	for _, name := range []string{"../eth0", "/eth0", "eth0/", "eth0//1", "eth 0", `eth"0`, strings.Repeat("a", MaxIfaceName+1)} {
		cfg := snmpIfaceConfig(name)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
}

func TestHomeGraphsInterfaceNames(t *testing.T) {
	for _, name := range []string{"GigabitEthernet1/0/1", "ge-0/0/0.0", "vlan:10"} {
		cfg := snmpIfaceConfig(name)
		cfg.HomeGraphs = &HomeGraphs{
			SelectedGroup: "ifaces",
			Groups: []HomeGraphGroup{{
				ID: "ifaces", Title: "Interfaces", Order: 1,
				Graphs: []HomeGraph{{
					Title: "in",
					Series: []HomeSeries{{
						Target: "switch", Metric: "if_in_octets_per_second", Interface: name,
					}},
				}},
			}},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	cfg := snmpIfaceConfig("eth0")
	cfg.HomeGraphs = &HomeGraphs{
		Groups: []HomeGraphGroup{{
			ID: "ifaces",
			Graphs: []HomeGraph{{
				Series: []HomeSeries{{Target: "switch", Metric: "if_in_octets_per_second", Interface: "../eth0"}},
			}},
		}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("homeGraphs accepted ../eth0")
	}
}

func TestIfaceIdentPeplinkNames(t *testing.T) {
	used := map[string]struct{}{}
	cases := []struct {
		raw, want string
	}{
		{"WAN - VLAN11 - Primary Starlink", "WAN-VLAN11-Primary-Starlink"},
		{"Cellular (T-Mobile)", "Cellular-T-Mobile"},
		{"Wi-Fi WAN on 2.4 GHz", "Wi-Fi-WAN-on-2.4-GHz"},
		{"Wi-Fi WAN on 5 GHz", "Wi-Fi-WAN-on-5-GHz"},
		{"VA-TUN (1 - VA-DEFAULT) - VA-TUN", "VA-TUN-1-VA-DEFAULT-VA-TUN"},
		{"OH-TUN (1 - OH-DEFAULT) - OHIO-SF", "OH-TUN-1-OH-DEFAULT-OHIO-SF"},
		{"GigabitEthernet1/0/1", "GigabitEthernet1/0/1"},
	}
	for i, tc := range cases {
		got := IfaceIdent(tc.raw, i+1, used)
		if got != tc.want {
			t.Errorf("IfaceIdent(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if err := ValidIface(got); err != nil {
			t.Errorf("sanitized %q: %v", got, err)
		}
		if label := IfaceLabel(tc.raw, got); tc.raw != got && label != tc.raw {
			t.Errorf("IfaceLabel(%q, %q) = %q", tc.raw, got, label)
		}
		if tc.raw == got && IfaceLabel(tc.raw, got) != "" {
			t.Errorf("valid name %q stored a label", tc.raw)
		}
	}
}

func TestIfaceIdentCollision(t *testing.T) {
	used := map[string]struct{}{}
	first := IfaceIdent("WAN (A)", 1, used)
	second := IfaceIdent("WAN A", 2, used)
	if first != "WAN-A" {
		t.Fatalf("first %q", first)
	}
	if second != "WAN-A-2" {
		t.Fatalf("second %q", second)
	}
	if err := ValidIface(first); err != nil {
		t.Fatal(err)
	}
	if err := ValidIface(second); err != nil {
		t.Fatal(err)
	}
}

func TestInterfaceLabel(t *testing.T) {
	cfg := snmpIfaceConfig("WAN-VLAN11-Primary-Starlink")
	cfg.Targets[0].SNMP.Interfaces[0].Label = "WAN - VLAN11 - Primary Starlink"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Targets[0].SNMP.Interfaces[0].DisplayName(); got != "WAN - VLAN11 - Primary Starlink" {
		t.Fatalf("DisplayName %q", got)
	}
	data, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"label": "WAN - VLAN11 - Primary Starlink"`) {
		t.Fatalf("label missing from pretty JSON\n%s", data)
	}
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Targets[0].SNMP.Interfaces[0].Label != "WAN - VLAN11 - Primary Starlink" {
		t.Fatalf("loaded %+v", loaded.Targets[0].SNMP.Interfaces[0])
	}

	same := snmpIfaceConfig("eth0")
	same.Targets[0].SNMP.Interfaces[0].Label = "eth0"
	data, err = Marshal(same)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"label"`) {
		t.Fatalf("identical label was saved\n%s", data)
	}

	empty := snmpIfaceConfig("eth0")
	data, err = Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"label"`) {
		t.Fatalf("empty label was saved\n%s", data)
	}

	bad := snmpIfaceConfig("eth0")
	bad.Targets[0].SNMP.Interfaces[0].Label = "wan\n0"
	if err := bad.Validate(); err == nil {
		t.Fatal("newline label accepted")
	}
	long := snmpIfaceConfig("eth0")
	long.Targets[0].SNMP.Interfaces[0].Label = strings.Repeat("a", MaxIfaceLabel+1)
	if err := long.Validate(); err == nil {
		t.Fatal("long label accepted")
	}
	ok := snmpIfaceConfig("eth0")
	ok.Targets[0].SNMP.Interfaces[0].Label = "Cellular (T-Mobile)"
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if (Interface{Name: "eth0"}).DisplayName() != "eth0" {
		t.Fatal("empty label should fall back to name")
	}
}

func snmpIfaceConfig(name string) Config {
	cfg := Default()
	cfg.Targets = []Target{{
		Name: "switch", Address: "192.0.2.20",
		SNMP: &SNMP{
			Version: SNMPV2c, Community: "public",
			Interfaces: []Interface{{Name: name}},
		},
	}}
	return cfg
}
