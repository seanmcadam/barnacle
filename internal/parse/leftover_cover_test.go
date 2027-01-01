// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRawCountUnmarshalJSON(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantN   int64
		wantStr string
		wantErr bool
	}{
		{name: "quoted annotated raw", in: `"35 (Min/Max 20/55)"`, wantN: 35, wantStr: "35 (Min/Max 20/55)"},
		{name: "quoted bare number", in: `"42"`, wantN: 42, wantStr: "42"},
		{name: "empty quoted string", in: `""`, wantN: 0, wantStr: ""},
		{name: "whitespace quoted string", in: `"   "`, wantN: 0, wantStr: "   "},
		{name: "invalid quoted number", in: `"nope"`, wantErr: true},
		{name: "quoted overflow", in: `"999999999999999999999"`, wantErr: true},
		{name: "unterminated quoted string", in: `"35`, wantErr: true},
		{name: "bare number fallback", in: `35`, wantN: 35},
		{name: "bare zero", in: `0`, wantN: 0},
		{name: "null leaves the zero value", in: `null`, wantN: 0, wantStr: ""},
		{name: "empty input leaves the zero value", in: ``, wantN: 0, wantStr: ""},
		{name: "object value and string", in: `{"value":35,"string":"35 (Min/Max 20/55)"}`, wantN: 35, wantStr: "35 (Min/Max 20/55)"},
		{name: "malformed object", in: `{"value":`, wantErr: true},
		{name: "object with a string value", in: `{"value":"x"}`, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got rawCount
			err := got.UnmarshalJSON([]byte(tc.in))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("accepted %s as %+v", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.N != tc.wantN || got.String != tc.wantStr {
				t.Fatalf("got %+v want n=%d string=%q", got, tc.wantN, tc.wantStr)
			}
		})
	}

	disk := mustParseSmart(t, []byte(`{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_attributes":{"table":[{"id":194,"raw":"35 (Min/Max 20/55)"}]}}`))
	if !disk.TemperatureKnown || disk.Temperature != 35 {
		t.Fatalf("quoted attribute 194 %+v", disk)
	}
	if _, err := ParseSmartctl([]byte(`{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_attributes":{"table":[{"id":5,"raw":"nope"}]}}`)); err == nil {
		t.Fatal("invalid quoted raw accepted")
	}
}

func TestSmartVersionOverflowAndJSONFallback(t *testing.T) {
	overflow := strings.Repeat("9", 40)
	cases := []struct {
		name string
		in   string
	}{
		{name: "major overflow", in: "smartctl " + overflow + ".1"},
		{name: "minor overflow", in: "smartctl 7." + overflow},
		{name: "json major zero falls through to missing text", in: `{"smartctl":{"version":[0,4]}}`},
		{name: "malformed json falls through to missing text", in: `{not-json`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseSmartVersion([]byte(tc.in)); err == nil {
				t.Fatal("accepted overflow or incomplete version")
			}
		})
	}

	maj, min, err := ParseSmartVersion([]byte(`{"smartctl":{"version":[0,4]}}` + "\nsmartctl 7.4\n"))
	if err != nil || maj != 7 || min != 4 {
		t.Fatalf("json zero then text %d.%d %v", maj, min, err)
	}
}

func TestATAAttributeLeftovers(t *testing.T) {
	t.Run("attribute 9 does not replace a known power-on time", func(t *testing.T) {
		body := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"power_on_time":{"hours":10},"ata_smart_attributes":{"table":[{"id":9,"raw":{"value":99}}]}}`)
		disk := mustParseSmart(t, body)
		if !disk.PowerOnKnown || disk.PowerOnHours != 10 {
			t.Fatalf("power on %+v", disk)
		}
	})
	t.Run("attribute 9 fills hours when the document has none", func(t *testing.T) {
		body := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_attributes":{"table":[{"id":9,"raw":{"value":1234}}]}}`)
		disk := mustParseSmart(t, body)
		if !disk.PowerOnKnown || disk.PowerOnHours != 1234 {
			t.Fatalf("attr 9 %+v", disk)
		}
	})
	t.Run("a negative attribute 194 raw value is stored as 0 C", func(t *testing.T) {
		disk := mustParseSmart(t, ataTempJSON(-1, ""))
		if !disk.TemperatureKnown || disk.Temperature != 0 {
			t.Fatalf("negative raw %+v", disk)
		}
	})
	t.Run("leadingCelsius rejects a reading above a Celsius byte", func(t *testing.T) {
		disk := mustParseSmart(t, ataTempJSON(40, "300"))
		if disk.Temperature != 40 {
			t.Fatalf("oversize string %+v", disk.Temperature)
		}
		disk = mustParseSmart(t, ataTempJSON(300, "256 (Min/Max 0/1)"))
		if disk.Temperature != 44 {
			t.Fatalf("256 falls back to the low byte %+v", disk.Temperature)
		}
		if n, ok := leadingCelsius("  "); ok || n != 0 {
			t.Fatalf("blank %d %v", n, ok)
		}
		if n, ok := leadingCelsius("C35"); ok || n != 0 {
			t.Fatalf("no digits %d %v", n, ok)
		}
		if n, ok := leadingCelsius("35.0"); !ok || n != 35 {
			t.Fatalf("decimal prefix %d %v", n, ok)
		}
	})
	t.Run("ataCelsius uses the decoded string, packed low byte, and unpacked value", func(t *testing.T) {
		if got := ataCelsius(236224512035, "35 (Min/Max 20/55)"); got != 35 {
			t.Fatalf("string %v", got)
		}
		if got := ataCelsius(236224512035, ""); got != 35 {
			t.Fatalf("packed %v", got)
		}
		if got := ataCelsius(-3, ""); got != 0 {
			t.Fatalf("negative %v", got)
		}
		if got := ataCelsius(42, "nope"); got != 42 {
			t.Fatalf("unpacked %v", got)
		}
	})
}

func TestSelfTestEmptyAndKnown(t *testing.T) {
	disk := mustParseSmart(t, ataSelfTestJSON(`{"status":{}}`))
	if disk.SelfTestKnown || disk.SelfTestPass {
		t.Fatalf("empty status %+v", disk)
	}
	disk = mustParseSmart(t, ataSelfTestJSON(`{"status":null}`))
	if disk.SelfTestKnown {
		t.Fatalf("null status %+v", disk)
	}
	disk = mustParseSmart(t, ataSelfTestJSON(
		`{"status":{"value":0,"string":"Completed without error","passed":true}},`+
			`{"status":{"value":7,"string":"Completed: read failure","passed":false}}`))
	if !disk.SelfTestKnown || !disk.SelfTestPass {
		t.Fatalf("newest completed %+v", disk)
	}

	var known Disk
	if !takeSelfTest(&known, &selfStatus{Passed: boolPtr(true)}) {
		t.Fatal("first completed test should stop the search")
	}
	if takeSelfTest(&known, &selfStatus{Passed: boolPtr(false)}) != true || !known.SelfTestPass {
		t.Fatalf("already known %+v", known)
	}
	pass, ok := selfTestPass(&selfStatus{})
	if pass || ok {
		t.Fatalf("empty status pass=%v known=%v", pass, ok)
	}
	pass, ok = selfTestPass(nil)
	if pass || ok {
		t.Fatalf("nil status pass=%v known=%v", pass, ok)
	}
}

func TestIdentifyFortinetAPCAndTypeLeftovers(t *testing.T) {
	cases := []struct {
		name  string
		facts IdentityFacts
		want  DeviceIdentity
	}{
		{
			name:  "fortinet pen fills vendor from a generic descr",
			facts: IdentityFacts{SysObjectID: "1.3.6.1.4.1.12356.101.1", SysDescr: "lab appliance"},
			want:  DeviceIdentity{Vendor: "Fortinet", Source: "snmp"},
		},
		{
			name:  "fortinet descr without a model is still a firewall",
			facts: IdentityFacts{SysDescr: "Fortinet appliance"},
			want:  DeviceIdentity{Vendor: "Fortinet", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "apc descr without ups or a model stays vendor only",
			facts: IdentityFacts{SysDescr: "APC 123"},
			want:  DeviceIdentity{Vendor: "APC", Source: "snmp"},
		},
		{
			name:  "apc smart-ups without a model token uses the product name",
			facts: IdentityFacts{SysDescr: "APC xsmart-ups"},
			want:  DeviceIdentity{Vendor: "APC", Model: "Smart-UPS", Type: "ups", Source: "snmp"},
		},
		{
			name:  "cisco nexus descr is a switch",
			facts: IdentityFacts{SysDescr: "Cisco Nexus 9000"},
			want:  DeviceIdentity{Vendor: "Cisco", Type: "switch", Source: "snmp"},
		},
		{
			name:  "cisco ws-c model infers a switch",
			facts: IdentityFacts{SysDescr: "Cisco IOS Software WS-C2960"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "WS-C2960", Type: "switch", Source: "snmp"},
		},
		{
			name:  "cisco n9k model infers a switch",
			facts: IdentityFacts{SysDescr: "Cisco N9K-C93180YC-FX"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "N9K-C93180YC-FX", Type: "switch", Source: "snmp"},
		},
		{
			name:  "cisco isr model infers a router",
			facts: IdentityFacts{SysDescr: "Cisco ISR4331"},
			want:  DeviceIdentity{Vendor: "Cisco", Model: "ISR4331", Type: "router", Source: "snmp"},
		},
		{
			name:  "juniper srx without a model token is a firewall",
			facts: IdentityFacts{SysDescr: "Juniper srx firewall"},
			want:  DeviceIdentity{Vendor: "Juniper", Type: "firewall", Source: "snmp"},
		},
		{
			name:  "juniper qfx without a model token is a switch",
			facts: IdentityFacts{SysDescr: "Juniper qfx fabric"},
			want:  DeviceIdentity{Vendor: "Juniper", Type: "switch", Source: "snmp"},
		},
		{
			name:  "juniper mx without a model token is a router",
			facts: IdentityFacts{SysDescr: "Juniper mx chassis"},
			want:  DeviceIdentity{Vendor: "Juniper", Type: "router", Source: "snmp"},
		},
		{
			name:  "juniper switch keyword without a model token",
			facts: IdentityFacts{SysDescr: "Juniper switch"},
			want:  DeviceIdentity{Vendor: "Juniper", Type: "switch", Source: "snmp"},
		},
		{
			name:  "juniper router keyword without a model token",
			facts: IdentityFacts{SysDescr: "Juniper router"},
			want:  DeviceIdentity{Vendor: "Juniper", Type: "router", Source: "snmp"},
		},
		{
			name:  "juniper ex2 without a model token is a switch",
			facts: IdentityFacts{SysDescr: "Juniper ex2"},
			want:  DeviceIdentity{Vendor: "Juniper", Model: "ex2", Type: "switch", Source: "snmp"},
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

	if got := ciscoTypeFromModel("WS-C2960"); got != "switch" {
		t.Fatalf("ws-c %q", got)
	}
	if got := ciscoTypeFromModel("N9K-C93180"); got != "switch" {
		t.Fatalf("n9k %q", got)
	}
	if got := ciscoTypeFromModel("ISR4331"); got != "router" {
		t.Fatalf("isr %q", got)
	}
	if got := ciscoTypeFromModel("C9300"); got != "switch" {
		t.Fatalf("c9 %q", got)
	}
	if got := ciscoTypeFromModel("unknown"); got != "" {
		t.Fatalf("unknown %q", got)
	}
	if got := juniperTypeFromModel("acx710"); got != "router" {
		t.Fatalf("acx %q", got)
	}
	if got := juniperTypeFromModel("unknown"); got != "" {
		t.Fatalf("unknown juniper %q", got)
	}
	if got := vendorFromPEN("12356"); got != "Fortinet" {
		t.Fatalf("fortinet pen %q", got)
	}
}

func TestProcShortReadsOverflowAndBadNames(t *testing.T) {
	tooMany := strings.Repeat("intr 1\n", maxProcLines+1)
	if _, err := ParseProcStat([]byte(tooMany)); err == nil {
		t.Fatal("stat accepted too many lines")
	}
	if _, err := ParseMemInfo([]byte(tooMany)); err == nil {
		t.Fatal("meminfo accepted too many lines")
	}
	if _, err := ParseNetDev([]byte(tooMany)); err == nil {
		t.Fatal("netdev accepted too many lines")
	}
	if _, err := ParseLoadavg([]byte(tooMany)); err == nil {
		t.Fatal("loadavg accepted too many lines")
	}
	if _, err := ParseMemInfo(make([]byte, maxInput+1)); err == nil {
		t.Fatal("meminfo limit")
	}
	if _, err := ParseNetDev(make([]byte, maxInput+1)); err == nil {
		t.Fatal("netdev limit")
	}
	if _, err := ParseTemp(make([]byte, maxInput+1)); err == nil {
		t.Fatal("temp limit")
	}

	if _, err := ParseProcStat([]byte("cpu 1 2 3\n")); err == nil {
		t.Fatal("short cpu line")
	}
	if _, err := ParseProcStat([]byte("cpu 1 2 3 123456789012345678901\n")); err == nil {
		t.Fatal("cpu field longer than 20 digits")
	}

	maxKB := strconv.FormatUint(math.MaxUint64/1024, 10)
	overflowFree := "MemTotal: " + maxKB + " kB\nMemFree: " + maxKB + " kB\nBuffers: 1 kB\nCached: 0 kB\n"
	if _, err := ParseMemInfo([]byte(overflowFree)); err == nil {
		t.Fatal("available free+buffers overflow accepted")
	}
	overflowCached := "MemTotal: " + maxKB + " kB\nMemFree: " + maxKB + " kB\nBuffers: 0 kB\nCached: 1 kB\n"
	if _, err := ParseMemInfo([]byte(overflowCached)); err == nil {
		t.Fatal("available cached overflow accepted")
	}
	if _, err := ParseMemInfo([]byte("MemTotal: 1 kB\nnote\n")); err != nil {
		t.Fatal(err)
	}

	if _, err := ParseLoadavg([]byte("1.0 " + strings.Repeat("1", 33) + " 0.1\n")); err == nil {
		t.Fatal("long load field")
	}
	if _, err := ParseLoadavg([]byte("-1 0 0\n")); err == nil {
		t.Fatal("negative load")
	}
	if _, err := ParseLoadavg([]byte("+Inf 0 0\n")); err == nil {
		t.Fatal("inf load")
	}

	counters := strings.Repeat(" 0", 16)
	if _, err := ParseNetDev([]byte(":" + counters + "\n")); err == nil {
		t.Fatal("empty iface name")
	}
	longName := strings.Repeat("e", maxIfaceName+1)
	if _, err := ParseNetDev([]byte(longName + ":" + counters + "\n")); err == nil {
		t.Fatal("long iface name")
	}
	tooLongErr := strings.Repeat("n", 41)
	if _, err := ParseNetDev([]byte(tooLongErr + ":" + counters + "\n")); err == nil {
		t.Fatal("iface name with a clipped error")
	}
	if trimErr(tooLongErr) != tooLongErr[:40] {
		t.Fatal("trimErr clip")
	}

	if _, err := (CPU{User: math.MaxUint64, Nice: 1}).Total(); err == nil {
		t.Fatal("cpu total overflow")
	}
	if _, err := (CPU{Idle: math.MaxUint64, IOWait: 1}).IdleAll(); err == nil {
		t.Fatal("idle overflow")
	}
	if _, ok := CPUPercent(CPU{User: math.MaxUint64, Nice: 1}, CPU{User: 1}); ok {
		t.Fatal("prev total overflow produced a percent")
	}
	if _, ok := CPUPercent(CPU{User: 1}, CPU{User: math.MaxUint64, Nice: 1}); ok {
		t.Fatal("next total overflow produced a percent")
	}
	if _, ok := CPUPercent(CPU{Idle: math.MaxUint64, IOWait: 1, User: 1}, CPU{Idle: 1, User: 2}); ok {
		t.Fatal("prev idle overflow produced a percent")
	}
	if _, ok := CPUPercent(CPU{Idle: 1, User: 1}, CPU{Idle: math.MaxUint64, IOWait: 1, User: 2}); ok {
		t.Fatal("next idle overflow produced a percent")
	}
	if pct, ok := CPUPercent(CPU{Idle: 10, User: 10}, CPU{Idle: 12, User: 20}); !ok || pct <= 0 {
		t.Fatalf("busy sample %v %v", pct, ok)
	}
	if _, ok := CPUPercent(CPU{Idle: 10, User: 10}, CPU{Idle: 4, User: 20}); ok {
		t.Fatal("idle reset produced a percent")
	}
}

func TestDarwinAndHostParserLeftovers(t *testing.T) {
	if _, err := ParseVMStat([]byte("Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 1.\nPages active:\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseVMStat([]byte("Pages free: 1.\n")); err == nil {
		t.Fatal("vm_stat without a page size")
	}
	if _, err := ParseNetstatIB([]byte("en0 1500 <Link#1>\n")); err == nil {
		t.Fatal("link marker at the end of the row")
	}
	ifaces, err := ParseNetstatIB([]byte("lo0 16384 <Link#1> 1 0 1 1 0 1\nshort\nName Mtu\n"))
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo0" {
		t.Fatalf("ignored rows %+v %v", ifaces, err)
	}

	header := "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
	longMount := "/" + strings.Repeat("m", 256)
	if _, err := ParseDF([]byte(header + "/dev/sda1 1 1 1 1% " + longMount + "\n")); err == nil {
		t.Fatal("df mount longer than 256")
	}
	if _, err := ParseDF([]byte(header + " 1 1 1 1% /\n")); err == nil {
		t.Fatal("df empty filesystem name")
	}

	if _, err := ParseFping([]byte(strings.Repeat("192.0.2.1 : 1\n", maxFpingLines+1))); err == nil {
		t.Fatal("fping accepted too many lines")
	}
	tokens := strings.Repeat("1 ", maxFpingTokens+1)
	if _, err := ParseFping([]byte("192.0.2.1 : " + tokens + "\n")); err == nil {
		t.Fatal("fping accepted too many probes")
	}

	rest := "cpu.load=10\nmem.total_kb=1000\n"
	if _, err := ParseCIM([]byte(rest + "mem.free_kb=99999999999999999999\n")); err == nil {
		t.Fatal("cim free overflow")
	}
	if _, err := ParseCIM([]byte(rest + "mem.free_kb=100\ndisk.id=C: disk.size=10 disk.free=99999999999999999999\n")); err == nil {
		t.Fatal("cim disk free overflow")
	}
	if _, err := ParseCIM([]byte(rest + "mem.free_kb=100\nnet.id=Ethernet net.in=1 net.out=99999999999999999999\n")); err == nil {
		t.Fatal("cim nic out overflow")
	}
}

func TestSyslogAndTrapLeftovers(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	if _, err := ParseSyslog([]byte("<34>1  host app proc msgid - msg"), now); err == nil {
		t.Fatal("5424 missing timestamp accepted")
	}
	msg, err := ParseSyslog([]byte("<13>Oct 11 22:14:15 host hello"), time.Date(2026, 10, 11, 22, 14, 15, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Host != "host" || msg.Message != "hello" {
		t.Fatalf("%+v", msg)
	}

	raw := mustV3(t, Security{User: "barnacle"})
	if _, err := ParseTrap(raw, Security{}); err == nil {
		t.Fatal("v3 trap accepted with no credentials")
	}
	if _, err := ParseTrap(raw, Security{Community: "public"}); err == nil {
		t.Fatal("v3 trap accepted with only a community")
	}
}

func boolPtr(v bool) *bool { return &v }

func TestRawCountJSONRoundTripThroughEncoding(t *testing.T) {
	var got rawCount
	if err := json.Unmarshal([]byte(`"35 (Min/Max 20/55)"`), &got); err != nil {
		t.Fatal(err)
	}
	if got.N != 35 || got.String != "35 (Min/Max 20/55)" {
		t.Fatalf("%+v", got)
	}
}
