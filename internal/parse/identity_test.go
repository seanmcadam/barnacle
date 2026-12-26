// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestIdentifySNMPGolden(t *testing.T) {
	t.Run("golden: an SNMP sysDescr / sysObjectID fixture yields the expected vendor and model", func(t *testing.T) {
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "identity-snmp.input"))
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			name, oid, descr, ok := splitIdentityFixture(line)
			if !ok {
				t.Fatalf("fixture %q", line)
			}
			got := IdentifyDevice(IdentityFacts{SysDescr: descr, SysObjectID: oid})
			fmt.Fprintf(&out, "%s vendor=%s model=%s type=%s source=%s\n", name, got.Vendor, got.Model, got.Type, got.Source)
		}
		testutil.Golden(t, filepath.Join("testdata", "identity-snmp.golden"), []byte(out.String()))
	})
}

func TestIdentifyDevice(t *testing.T) {
	cases := []struct {
		name  string
		facts IdentityFacts
		want  DeviceIdentity
	}{
		{
			name: "cisco sysDescr and sysObjectID",
			facts: IdentityFacts{
				SysObjectID: "1.3.6.1.4.1.9.1.516",
				SysDescr:    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
			},
			want: DeviceIdentity{Vendor: "Cisco", Model: "C2960", Type: "switch", Source: "snmp"},
		},
		{
			name:  "partial cisco sysObjectID leaves model and type empty",
			facts: IdentityFacts{SysObjectID: ".1.3.6.1.4.1.9.1.1", SysDescr: "agent"},
			want:  DeviceIdentity{Vendor: "Cisco", Source: "snmp"},
		},
		{
			name: "http proxmox fills vendor and type",
			facts: IdentityFacts{HTTP: []HTTPHint{{
				Server: "pve-api-daemon/3.0", Title: "Proxmox VE",
			}}},
			want: DeviceIdentity{Vendor: "Proxmox", Type: "server", Source: "http"},
		},
		{
			name:  "ssh rosssh identifies mikrotik",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-ROSSSH"},
			want:  DeviceIdentity{Vendor: "MikroTik", Type: "router", Source: "ssh"},
		},
		{
			name:  "ssh ubuntu banner identifies ubuntu",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
			want:  DeviceIdentity{Vendor: "Ubuntu", Source: "ssh"},
		},
		{
			name:  "generic openssh stays unidentified",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-OpenSSH_9.0"},
			want:  DeviceIdentity{},
		},
		{
			name:  "dropbear alone stays unidentified",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-dropbear_2022.83"},
			want:  DeviceIdentity{},
		},
		{
			name:  "starlink grpc identifies the dish",
			facts: IdentityFacts{Starlink: true},
			want:  DeviceIdentity{Vendor: "SpaceX", Model: "Starlink", Type: "satellite", Source: "starlink"},
		},
		{
			name: "http fills type when snmp matched only vendor",
			facts: IdentityFacts{
				SysObjectID: "1.3.6.1.4.1.6574.1",
				SysDescr:    "agent",
				HTTP:        []HTTPHint{{Title: "Synology DSM"}},
			},
			want: DeviceIdentity{Vendor: "Synology", Type: "nas", Source: "snmp+http"},
		},
		{
			name: "linux snmp plus proxmox http prefers proxmox",
			facts: IdentityFacts{
				SysObjectID: "1.3.6.1.4.1.8072.3.2.10",
				SysDescr:    "Linux pve 6.8.12-1-pve",
				HTTP:        []HTTPHint{{Server: "pve", Title: "Proxmox VE"}},
			},
			want: DeviceIdentity{Vendor: "Proxmox", Type: "server", Source: "snmp+http"},
		},
		{
			name:  "unmatched facts stay empty",
			facts: IdentityFacts{SysDescr: "lab device", SSHBanner: "SSH-2.0-OpenSSH_9.0"},
			want:  DeviceIdentity{},
		},
		{
			name:  "linux raspberry pi sysDescr",
			facts: IdentityFacts{SysDescr: "Linux raspberrypi 6.6.31"},
			want:  DeviceIdentity{Vendor: "Linux", Model: "Raspberry Pi", Source: "snmp"},
		},
		{
			name: "http title identifies pi-hole",
			facts: IdentityFacts{HTTP: []HTTPHint{{
				Title: "Pi-hole",
			}}},
			want: DeviceIdentity{Vendor: "Pi-hole", Type: "dns", Source: "http"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IdentifyDevice(tc.facts)
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
			if tc.want.Identified() != got.Identified() {
				t.Fatalf("identified %v", got.Identified())
			}
		})
	}
}

func TestDeviceIdentitySummary(t *testing.T) {
	if got := (DeviceIdentity{}).Summary(); got != "unidentified" {
		t.Fatalf("empty summary %q", got)
	}
	got := DeviceIdentity{Vendor: "Cisco", Model: "C2960", Type: "switch"}.Summary()
	if got != "Cisco C2960 switch" {
		t.Fatalf("summary %q", got)
	}
	if got := (DeviceIdentity{Vendor: "Ubuntu"}).Summary(); got != "Ubuntu" {
		t.Fatalf("vendor-only summary %q", got)
	}
}

func splitIdentityFixture(line string) (name, oid, descr string, ok bool) {
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) != 3 {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}
