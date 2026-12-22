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
