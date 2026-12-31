// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"strings"
	"testing"
	"time"
)

func TestIdentifyVendorDescrAndPEN(t *testing.T) {
	cases := []struct {
		name  string
		facts IdentityFacts
		want  DeviceIdentity
	}{
		{
			name:  "mikrotik descr crs switch",
			facts: IdentityFacts{SysDescr: "MikroTik CRS326-24G-2S+"},
			want:  DeviceIdentity{Vendor: "MikroTik", Model: "CRS326-24G-2S", Type: "switch", Source: "snmp"},
		},
		{
			name:  "mikrotik pen fills model from descr",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.14988.1", SysDescr: "lab RB750Gr3"},
			want:  DeviceIdentity{Vendor: "MikroTik", Model: "RB750Gr3", Type: "router", Source: "snmp"},
		},
		{
			name:  "ubiquiti switch descr",
			facts: IdentityFacts{SysDescr: "Ubiquiti UniFi Switch USW-24"},
			want:  DeviceIdentity{Vendor: "Ubiquiti", Model: "USW-24", Type: "switch", Source: "snmp"},
		},
		{
			name:  "ubiquiti pen fills edgerouter",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.41112.1", SysDescr: "EdgeRouter ER-4"},
			want:  DeviceIdentity{Vendor: "Ubiquiti", Model: "ER-4", Type: "router", Source: "snmp"},
		},
		{
			name:  "qnap descr",
			facts: IdentityFacts{SysDescr: "QNAP TS-231P NAS"},
			want:  DeviceIdentity{Vendor: "QNAP", Model: "TS-231P", Type: "nas", Source: "snmp"},
		},
		{
			name:  "qnap pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.24681.1", SysDescr: "storage TS-453Be"},
			want:  DeviceIdentity{Vendor: "QNAP", Model: "TS-453Be", Type: "nas", Source: "snmp"},
		},
		{
			name:  "apc ups descr",
			facts: IdentityFacts{SysDescr: "American Power Conversion UPS"},
			want:  DeviceIdentity{Vendor: "APC", Type: "ups", Source: "snmp"},
		},
		{
			name:  "apc smart-ups without model token",
			facts: IdentityFacts{SysDescr: "APC Smart-UPS"},
			want:  DeviceIdentity{Vendor: "APC", Model: "Smart-UPS", Type: "ups", Source: "snmp"},
		},
		{
			name:  "apc pen fills smt model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.318.1.3", SysDescr: "card SMT1500"},
			want:  DeviceIdentity{Vendor: "APC", Model: "SMT1500", Type: "ups", Source: "snmp"},
		},
		{
			name:  "aruba descr",
			facts: IdentityFacts{SysDescr: "ArubaOS-Switch 2930F"},
			want:  DeviceIdentity{Vendor: "Aruba", Model: "2930F", Type: "switch", Source: "snmp"},
		},
		{
			name:  "aruba pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.14823.1.1", SysDescr: "JL255A chassis"},
			want:  DeviceIdentity{Vendor: "Aruba", Model: "JL255A", Type: "switch", Source: "snmp"},
		},
		{
			name:  "hp procurve descr",
			facts: IdentityFacts{SysDescr: "HP ProCurve Switch 2530"},
			want:  DeviceIdentity{Vendor: "HP", Type: "switch", Source: "snmp"},
		},
		{
			name:  "hp pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.11.2.3.7.11", SysDescr: "J9772A 2530"},
			want:  DeviceIdentity{Vendor: "HP", Model: "J9772A", Type: "", Source: "snmp"},
		},
		{
			name:  "hewlett packard descr",
			facts: IdentityFacts{SysDescr: "Hewlett Packard Enterprise switch"},
			want:  DeviceIdentity{Vendor: "HP", Type: "switch", Source: "snmp"},
		},
		{
			name:  "netgear descr",
			facts: IdentityFacts{SysDescr: "NETGEAR GS308T switch"},
			want:  DeviceIdentity{Vendor: "Netgear", Model: "GS308T", Type: "switch", Source: "snmp"},
		},
		{
			name:  "netgear pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.4526.100", SysDescr: "GS724T"},
			want:  DeviceIdentity{Vendor: "Netgear", Model: "GS724T", Type: "switch", Source: "snmp"},
		},
		{
			name:  "fortinet descr",
			facts: IdentityFacts{SysDescr: "Fortinet FortiGate-40F"},
			want:  DeviceIdentity{Vendor: "Fortinet", Model: "FortiGate-40F", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "fortinet pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.12356.101.1", SysDescr: "FortiGate-60F"},
			want:  DeviceIdentity{Vendor: "Fortinet", Model: "FortiGate-60F", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "palo alto descr",
			facts: IdentityFacts{SysDescr: "Palo Alto Networks PA-440"},
			want:  DeviceIdentity{Vendor: "Palo Alto", Model: "PA-440", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "palo alto pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.25461.2.3", SysDescr: "PA-220"},
			want:  DeviceIdentity{Vendor: "Palo Alto", Model: "PA-220", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "pfsense descr",
			facts: IdentityFacts{SysDescr: "pfSense.example 2.7.2-RELEASE"},
			want:  DeviceIdentity{Vendor: "Netgate", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "opnsense descr",
			facts: IdentityFacts{SysDescr: "OPNsense.example 24.1"},
			want:  DeviceIdentity{Vendor: "OPNsense", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "openwrt descr",
			facts: IdentityFacts{SysDescr: "OpenWrt 23.05.2"},
			want:  DeviceIdentity{Vendor: "OpenWrt", Type: "router", Source: "snmp"},
		},
		{
			name:  "unknown descr stays empty",
			facts: IdentityFacts{SysDescr: "lab appliance", SysObjectID: "1.3.6.1.4.1.99999.1"},
			want:  DeviceIdentity{},
		},
		{
			name:  "cisco asa descr",
			facts: IdentityFacts{SysDescr: "Cisco Adaptive Security Appliance ASA5506"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "ASA5506", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "cisco ios xe switch model",
			facts: IdentityFacts{SysDescr: "Cisco IOS XE Software, C9300"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "C9300", Type: "switch", Source: "snmp"},
		},
		{
			name:  "cisco router descr",
			facts: IdentityFacts{SysDescr: "Cisco ISR4331 router"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "ISR4331", Type: "router", Source: "snmp"},
		},
		{
			name:  "cisco pen fills firewall model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.9.1.1", SysDescr: "FPR1010"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "FPR1010", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "juniper srx descr",
			facts: IdentityFacts{SysDescr: "Juniper srx300 internet router"},
			want:  DeviceIdentity{Vendor: "Juniper", Model: "srx300", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "juniper mx descr",
			facts: IdentityFacts{SysDescr: "Juniper mx204 router"},
			want:  DeviceIdentity{Vendor: "Juniper", Model: "mx204", Type: "router", Source: "snmp"},
		},
		{
			name:  "juniper pen fills qfx",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.2636.1.1.1", SysDescr: "qfx5100-48s"},
			want:  DeviceIdentity{Vendor: "Juniper", Model: "qfx5100-48s", Type: "switch", Source: "snmp"},
		},
		{
			name:  "synology pen fills model",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.6574.1", SysDescr: "DS220+"},
			want:  DeviceIdentity{Vendor: "Synology", Model: "DS220+", Type: "nas", Source: "snmp"},
		},
		{
			name:  "net-snmp pen fills linux raspberry",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.8072.3.2.10", SysDescr: "Linux raspberrypi 6.6.31"},
			want:  DeviceIdentity{Vendor: "Linux", Model: "Raspberry Pi", Source: "snmp"},
		},
		{
			name:  "freebsd pen",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.2238.1", SysDescr: "agent"},
			want:  DeviceIdentity{Vendor: "FreeBSD", Source: "snmp"},
		},
		{
			name:  "tplink descr",
			facts: IdentityFacts{SysDescr: "TP-Link Archer"},
			want:  DeviceIdentity{Vendor: "TP-Link", Source: "snmp"},
		},
		{
			name:  "tplink pen",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.11863.1", SysDescr: "agent"},
			want:  DeviceIdentity{Vendor: "TP-Link", Source: "snmp"},
		},
		{
			name:  "proxmox descr",
			facts: IdentityFacts{SysDescr: "Proxmox VE"},
			want:  DeviceIdentity{Vendor: "Proxmox", Type: "server", Source: "snmp"},
		},
		{
			name:  "http pfsense",
			facts: IdentityFacts{HTTP: []HTTPHint{{Title: "pfSense - Login"}}},
			want:  DeviceIdentity{Vendor: "Netgate", Type: "firewall", Source: "http"},
		},
		{
			name:  "http opnsense",
			facts: IdentityFacts{HTTP: []HTTPHint{{Title: "OPNsense"}}},
			want:  DeviceIdentity{Vendor: "OPNsense", Type: "firewall", Source: "http"},
		},
		{
			name:  "http luci openwrt",
			facts: IdentityFacts{HTTP: []HTTPHint{{Title: "LuCI"}}},
			want:  DeviceIdentity{Vendor: "OpenWrt", Type: "router", Source: "http"},
		},
		{
			name:  "http qnap",
			facts: IdentityFacts{HTTP: []HTTPHint{{Title: "QNAP"}}},
			want:  DeviceIdentity{Vendor: "QNAP", Type: "nas", Source: "http"},
		},
		{
			name:  "http unifi ap",
			facts: IdentityFacts{HTTP: []HTTPHint{{Title: "UniFi AP"}}},
			want:  DeviceIdentity{Vendor: "Ubiquiti", Type: "access-point", Source: "http"},
		},
		{
			name:  "http mikrotik",
			facts: IdentityFacts{HTTP: []HTTPHint{{Server: "RouterOS"}}},
			want:  DeviceIdentity{Vendor: "MikroTik", Type: "router", Source: "http"},
		},
		{
			name:  "http fortigate",
			facts: IdentityFacts{HTTP: []HTTPHint{{Title: "FortiGate"}}},
			want:  DeviceIdentity{Vendor: "Fortinet", Type: "firewall", Source: "http"},
		},
		{
			name:  "http blank is ignored",
			facts: IdentityFacts{HTTP: []HTTPHint{{Server: "  ", Title: ""}}},
			want:  DeviceIdentity{},
		},
		{
			name:  "ssh cisco",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-Cisco-1.25"},
			want:  DeviceIdentity{Vendor: "Cisco", Source: "ssh"},
		},
		{
			name:  "ssh openwrt",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-OpenWrt"},
			want:  DeviceIdentity{Vendor: "OpenWrt", Type: "router", Source: "ssh"},
		},
		{
			name:  "ssh debian",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-OpenSSH_9.2p1 Debian-2"},
			want:  DeviceIdentity{Vendor: "Debian", Source: "ssh"},
		},
		{
			name:  "ssh freebsd",
			facts: IdentityFacts{SSHBanner: "SSH-2.0-OpenSSH_9.2 FreeBSD-20230316"},
			want:  DeviceIdentity{Vendor: "FreeBSD", Source: "ssh"},
		},
		{
			name:  "malformed enterprise oid",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.abc", SysDescr: "lab"},
			want:  DeviceIdentity{},
		},
		{
			name:  "enterprise oid with empty pen",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.", SysDescr: "lab"},
			want:  DeviceIdentity{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IdentifyDevice(tc.facts)
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestSyslogBSDMonthsAndMalformed(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	months := []struct {
		name  string
		month time.Month
	}{
		{"Jan", time.January}, {"Feb", time.February}, {"Mar", time.March},
		{"Apr", time.April}, {"May", time.May}, {"Jun", time.June},
		{"Jul", time.July}, {"Aug", time.August}, {"Sep", time.September},
		{"Oct", time.October}, {"Nov", time.November}, {"Dec", time.December},
	}
	for _, tc := range months {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := ParseSyslog([]byte("<13>"+tc.name+" 11 22:14:15 host hello"), now)
			if err != nil {
				t.Fatal(err)
			}
			if msg.Time.Month() != tc.month || msg.Host != "host" || msg.Message != "hello" {
				t.Fatalf("%+v", msg)
			}
		})
	}

	rejects := []string{
		"<13>Oct xx 22:14:15 host msg",
		"<13>Oct 00 22:14:15 host msg",
		"<13>Oct 32 22:14:15 host msg",
		"<13>Oct 11 24:14:15 host msg",
		"<13>Oct 11 22:60:15 host msg",
		"<13>Oct 11 22:14:61 host msg",
		"<13>Oct 11 22-14:15 host msg",
		"<13>Oct 11 22:14:15",
		"<13>Oct 11 22:14:15  host msg",
		"<13>Oct 11 22:14:15 " + strings.Repeat("h", 256) + " msg",
		"<192>Oct 11 22:14:15 host msg",
		"<1a>Oct 11 22:14:15 host msg",
		"<34",
		"<34>1",
		"<34>1 2003-10-11T22:14:15.003Z",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid",
		"<34>1 2003-10-11T22:14:15.003Z  app proc msgid - msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid ",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid x msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [] msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id=] msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id x=1] msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id x=\"unterminated] msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id x=\"a\\",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id =\"1\"] msg",
		"<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id x=\"1\" y] msg",
		"\x00\r\n",
	}
	for _, in := range rejects {
		t.Run(in, func(t *testing.T) {
			if _, err := ParseSyslog([]byte(in), now); err == nil {
				t.Fatal("accepted malformed syslog")
			}
		})
	}

	if _, err := ParseSyslog([]byte("<13>1 - host app proc msgid - msg"), time.Time{}); err == nil {
		t.Fatal("nilvalue with zero now accepted")
	}

	escaped := `<34>1 2003-10-11T22:14:15.003Z host app proc msgid [id x="a\"b"] done`
	msg, err := ParseSyslog([]byte(escaped), now)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Message != "done" {
		t.Fatalf("escaped sd message %q", msg.Message)
	}

	hour, err := ParseSyslog([]byte("<13>Oct 11 22:14:15 host"), now)
	if err != nil {
		t.Fatal(err)
	}
	if hour.Message != "" || hour.Host != "host" {
		t.Fatalf("header only %+v", hour)
	}
}

func TestParseCIMLeftovers(t *testing.T) {
	const rest = "cpu.load=10\nmem.total_kb=1000\nmem.free_kb=100\n"
	cases := []struct {
		name string
		in   string
	}{
		{"missing memory", "cpu.load=10\n"},
		{"free exceeds total", "cpu.load=10\nmem.total_kb=10\nmem.free_kb=11\n"},
		{"disk free exceeds size", rest + "disk.id=C: disk.size=1 disk.free=2\n"},
		{"empty net name", rest + "net.id=  net.in=1 net.out=1\n"},
		{"bad mem total", "cpu.load=10\nmem.total_kb=999999999999999999999\nmem.free_kb=1\n"},
		{"bad disk size", rest + "disk.id=C: disk.size=nope disk.free=1\n"},
		{"bad nic counter", rest + "net.id=Ethernet net.in=nope net.out=1\n"},
		{"unknown line", rest + "widget=1\n"},
		{"cpu only separators", "cpu.load=,,,\nmem.total_kb=1000\nmem.free_kb=100\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCIM([]byte(tc.in))
			if tc.name == "cpu only separators" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted bad cim")
			}
		})
	}
	if _, err := ParseCIM(make([]byte, maxInput+1)); err == nil {
		t.Fatal("oversized cim accepted")
	}
	cim, err := ParseCIM([]byte(rest + "\n\ndisk.id=C: disk.size=10 disk.free=4\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cim.Disks) != 1 || cim.Disks[0].Free != 4 {
		t.Fatalf("%+v", cim)
	}
}

func TestParseLeftoverRejects(t *testing.T) {
	if _, err := ParseSysctl([]byte("1\n2\n")); err == nil {
		t.Fatal("short sysctl")
	}
	if _, err := ParseSysctl([]byte("0\n1\n1\n{ 0 0 0 }\n")); err == nil {
		t.Fatal("ncpu 0")
	}
	if _, err := ParseSysctl([]byte("1\n0\n1\n{ 0 0 0 }\n")); err == nil {
		t.Fatal("mem 0")
	}
	if _, err := ParseSysctl([]byte("1\n1\n0\n{ 0 0 0 }\n")); err == nil {
		t.Fatal("page 0")
	}
	if _, err := ParseSysctl([]byte("1\n1\n1\nnope\n")); err == nil {
		t.Fatal("bad load")
	}
	if _, err := ParseSysctl(make([]byte, maxInput+1)); err == nil {
		t.Fatal("sysctl limit")
	}

	if _, err := ParseVMStat([]byte("Mach Virtual Memory Statistics: (page size of 0 bytes)\nPages free: 1.\n")); err == nil {
		t.Fatal("page size 0")
	}
	if _, err := ParseVMStat([]byte("Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: nope.\n")); err == nil {
		t.Fatal("bad free pages")
	}
	if _, err := ParseVMStat([]byte("Mach Virtual Memory Statistics: (page size of 4096 bytes)\n")); err == nil {
		t.Fatal("missing free pages")
	}
	if _, err := ParseVMStat([]byte("Pages free:\nMach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 1.\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseVMStat(make([]byte, maxInput+1)); err == nil {
		t.Fatal("vmstat limit")
	}

	if _, err := ParseNetstatIB([]byte("Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes\n")); err == nil {
		t.Fatal("no link rows")
	}
	if _, err := ParseNetstatIB([]byte("en0 1500 <Link#1> 1 2\n")); err == nil {
		t.Fatal("short link row")
	}
	if _, err := ParseNetstatIB([]byte("en0 1500 <Link#1> aa:bb 1 0 nope 1 0 1\n")); err == nil {
		t.Fatal("bad counter")
	}
	if _, err := ParseNetstatIB([]byte(strings.Repeat("n", 33) + " 1500 <Link#1> 1 0 1 1 0 1\n")); err == nil {
		t.Fatal("long name")
	}
	ifaces, err := ParseNetstatIB([]byte("en0 1500 <Link#1> aa:bb:cc:dd:ee:ff 1 - 3 4 - 6\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ifaces) != 1 || ifaces[0].RxBytes != 3 || ifaces[0].TxErrors != 0 {
		t.Fatalf("%+v", ifaces)
	}
	if _, err := ParseNetstatIB(make([]byte, maxInput+1)); err == nil {
		t.Fatal("netstat limit")
	}

	if _, err := ParseDF(make([]byte, maxInput+1)); err == nil {
		t.Fatal("df limit")
	}
	if _, err := ParseDF([]byte("/dev/sda1 1 1 1 1% /\n")); err == nil {
		t.Fatal("df data as header")
	}
	if _, err := ParseDF([]byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 x 1 1 1% /\n")); err == nil {
		t.Fatal("df bad blocks")
	}
	if _, err := ParseDF([]byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1 x 1 1% /\n")); err == nil {
		t.Fatal("df bad used")
	}
	if _, err := ParseDF([]byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1 1 x 1% /\n")); err == nil {
		t.Fatal("df bad avail")
	}
	if _, err := ParseDF([]byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1 1 1 1%\n")); err == nil {
		t.Fatal("df short row")
	}
	if !DFWarning("df:") || DFWarning("df: 1 2 3") || DFWarning("ok") {
		t.Fatal("df warning")
	}

	if _, err := ParseFping(make([]byte, maxInput+1)); err == nil {
		t.Fatal("fping limit")
	}
	if _, err := ParseFping([]byte("bad host : 1.0\n")); err == nil {
		t.Fatal("empty target")
	}
	if _, err := ParseFping([]byte("192.0.2.10 :\n")); err == nil {
		t.Fatal("colon suffix empty burst")
	}

	if _, err := ParseProcStat(make([]byte, maxInput+1)); err == nil {
		t.Fatal("stat limit")
	}
	if _, err := ParseProcStat([]byte("cpu 1 2 3 4\ncpu0 1 x 3 4\n")); err == nil {
		t.Fatal("bad cpuN")
	}
	if _, err := ParseMemInfo([]byte("MemTotal:\n")); err == nil {
		t.Fatal("empty mem value")
	}
	if _, err := ParseMemInfo([]byte("MemTotal: 1 kB extra field\n")); err == nil {
		t.Fatal("too many mem fields")
	}
	if _, err := ParseMemInfo([]byte("MemTotal: 18014398509481984 kB\n")); err == nil {
		t.Fatal("mem overflow")
	}
	if _, err := ParseLoadavg([]byte("\n")); err == nil {
		t.Fatal("empty loadavg")
	}
	if _, err := ParseLoadavg([]byte("1.0 nope 0.1\n")); err == nil {
		t.Fatal("bad five")
	}
	if _, err := ParseLoadavg([]byte("1.0 0.1 nope\n")); err == nil {
		t.Fatal("bad fifteen")
	}
	if _, err := ParseNetDev([]byte("eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 x\n")); err == nil {
		t.Fatal("bad netdev counter")
	}
	if _, err := ParseNetDev([]byte("eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\neth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n")); err == nil {
		t.Fatal("duplicate netdev")
	}
	if _, err := ParseNetDev([]byte("bad name: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n")); err == nil {
		t.Fatal("bad iface name")
	}
	if _, err := ParseTemp([]byte("1000000001\n")); err == nil {
		t.Fatal("temp range")
	}
	if _, err := ParseTemp([]byte("1\n2\n")); err == nil {
		t.Fatal("temp multiline")
	}
	if _, err := ParseProcStat([]byte("cpu 1 2 3 4\ncpuX 1 2 3 4\n")); err != nil {
		t.Fatal(err)
	}
	if _, ok := CPUPercent(CPU{User: 1}, CPU{User: 1}); ok {
		t.Fatal("zero delta")
	}

	if _, _, err := ParseSmartVersion(make([]byte, maxInput+1)); err == nil {
		t.Fatal("version limit")
	}
	if _, err := ParseSmartScan(make([]byte, maxInput+1)); err == nil {
		t.Fatal("scan limit")
	}
	if _, err := ParseSmartScan([]byte(`{"devices":null}`)); err == nil {
		t.Fatal("nil devices")
	}
	if _, err := ParseSmartScan([]byte(`{"devices":[{"type":"ata"}]}`)); err == nil {
		t.Fatal("unnamed device")
	}
	if _, err := ParseSmartctl(make([]byte, maxInput+1)); err == nil {
		t.Fatal("smartctl limit")
	}
	disk, err := ParseSmartctl([]byte(`{"power_mode":"SLEEP","device":{"name":"/dev/sda"}}`))
	if err != nil || disk.Skipped != "sleep" {
		t.Fatalf("sleep %+v %v", disk, err)
	}
	disk, err = ParseSmartctl([]byte(`{"smartctl":{"messages":[{"string":"Device is in STANDBY mode"}]},"device":{"name":"/dev/sda"}}`))
	if err != nil || disk.Skipped != "standby" {
		t.Fatalf("standby message %+v %v", disk, err)
	}
	disk, err = ParseSmartctl([]byte(`{"smartctl":{"messages":[{"string":"Device is in SLEEP mode"}]},"device":{"name":"/dev/sda"}}`))
	if err != nil || disk.Skipped != "sleep" {
		t.Fatalf("sleep message %+v %v", disk, err)
	}
	if _, err := ParseSmartctl([]byte(`{"foo":1}`)); err == nil {
		t.Fatal("empty smart document")
	}
	maj, min, err := ParseSmartVersion([]byte(`{"smartctl":{"version":[7,4]}}`))
	if err != nil || maj != 7 || min != 4 {
		t.Fatalf("json version %d.%d %v", maj, min, err)
	}
	if _, _, err := ParseSmartVersion([]byte(`{"smartctl":{"version":[7]}}`)); err == nil {
		t.Fatal("short json version")
	}

	if trim([]byte(strings.Repeat("x", 90))) != strings.Repeat("x", 80) {
		t.Fatal("trim clip")
	}
}
