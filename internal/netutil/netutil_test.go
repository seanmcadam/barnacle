// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package netutil

import (
	"net"
	"testing"
)

func TestHost(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"192.0.2.1:161", "192.0.2.1"},
		{"  192.0.2.1:161  ", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[2001:db8::1]", "2001:db8::1"},
		{"[2001:db8::1]:9200", "2001:db8::1"},
		{"::ffff:192.0.2.1", "::ffff:192.0.2.1"},
		{"[::ffff:192.0.2.1]:80", "::ffff:192.0.2.1"},
		{"gateway.example", "gateway.example"},
		{"gateway.example:22", "gateway.example"},
		{"", ""},
		{"   ", ""},
	}
	for _, tc := range cases {
		if got := Host(tc.in); got != tc.want {
			t.Errorf("Host(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHostKeepPortHost(t *testing.T) {
	if got := HostKeepPortHost("192.0.2.1:161"); got != "192.0.2.1" {
		t.Fatalf("got %q", got)
	}
	if got := HostKeepPortHost("[2001:db8::1]:80"); got != "2001:db8::1" {
		t.Fatalf("got %q", got)
	}
	if got := HostKeepPortHost(":80"); got != ":80" {
		t.Fatalf("empty host kept port form, got %q", got)
	}
}

func TestLiteral(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"192.0.2.1:161", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"[::ffff:192.0.2.1]:80", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"[2001:db8::1]:9200", "2001:db8::1"},
		{"gateway.example", ""},
		{"gateway.example:22", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := Literal(tc.in); got != tc.want {
			t.Errorf("Literal(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonical(t *testing.T) {
	got, err := Canonical("  ::ffff:192.0.2.1  ")
	if err != nil {
		t.Fatal(err)
	}
	if got != "192.0.2.1" {
		t.Fatalf("got %q", got)
	}
	if _, ok := CanonicalOK("gateway"); ok {
		t.Fatal("hostname canonicalized")
	}
	if got := CanonicalOrKeep("2001:DB8::1"); got != "2001:db8::1" {
		t.Fatalf("keep canonical %q", got)
	}
	if got := CanonicalOrKeep("name-key"); got != "name-key" {
		t.Fatalf("keep name %q", got)
	}
}

func TestFamily(t *testing.T) {
	if family, ok := Family("192.0.2.1"); !ok || family != "-4" {
		t.Fatalf("ipv4 %s %v", family, ok)
	}
	if family, ok := Family("2001:db8::1"); !ok || family != "-6" {
		t.Fatalf("ipv6 %s %v", family, ok)
	}
	if family, ok := Family("::ffff:192.0.2.1"); !ok || family != "-4" {
		t.Fatalf("mapped %s %v", family, ok)
	}
	if family, ok := Family("gateway.example"); ok || family != "" {
		t.Fatalf("hostname %s %v", family, ok)
	}
	if !IsIP("192.0.2.1") || !IsIP("2001:db8::1") || IsIP("gateway") {
		t.Fatal("IsIP")
	}
}

func TestFamilyFromIPs(t *testing.T) {
	if family, ok := FamilyFromIPs([]net.IP{net.ParseIP("192.0.2.10")}); !ok || family != "-4" {
		t.Fatalf("a-only = %s %v", family, ok)
	}
	if family, ok := FamilyFromIPs([]net.IP{net.ParseIP("2001:db8::10")}); !ok || family != "-6" {
		t.Fatalf("aaaa-only = %s %v", family, ok)
	}
	if family, ok := FamilyFromIPs([]net.IP{net.ParseIP("2001:db8::10"), net.ParseIP("192.0.2.10")}); !ok || family != "-4" {
		t.Fatalf("dual-stack = %s %v", family, ok)
	}
	if family, ok := FamilyFromIPs([]net.IP{net.ParseIP("::ffff:192.0.2.10")}); !ok || family != "-4" {
		t.Fatalf("mapped = %s %v", family, ok)
	}
	if family, ok := FamilyFromIPs(nil); ok || family != "" {
		t.Fatalf("empty = %s %v", family, ok)
	}
}

func TestCloneAddr(t *testing.T) {
	if CloneAddr(nil) != nil {
		t.Fatal("nil addr")
	}
	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.8"), Port: 162, Zone: "eth0"}
	cloned, ok := CloneAddr(udp).(*net.UDPAddr)
	if !ok {
		t.Fatal("clone type")
	}
	udp.IP[0] = 10
	if cloned.IP.Equal(udp.IP) || cloned.Port != 162 || cloned.Zone != "eth0" {
		t.Fatalf("clone = %+v", cloned)
	}
	tcp := &net.TCPAddr{IP: net.ParseIP("2001:db8::9"), Port: 514}
	if CloneAddr(tcp) != tcp {
		t.Fatal("non-UDP addr was copied")
	}
}

func TestAddrHelpers(t *testing.T) {
	udp := &net.UDPAddr{IP: net.ParseIP("192.0.2.8"), Port: 162}
	if got := HostFromAddr(udp); got != "192.0.2.8" {
		t.Fatalf("udp host %q", got)
	}
	if got := IPFromAddr(udp); got == nil || !got.Equal(net.ParseIP("192.0.2.8")) {
		t.Fatalf("udp ip %v", got)
	}
	udp6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::8"), Port: 162}
	if got := HostFromAddr(udp6); got != "2001:db8::8" {
		t.Fatalf("udp6 host %q", got)
	}
	if HostFromAddr(nil) != "" || IPFromAddr(nil) != nil {
		t.Fatal("nil addr")
	}
	tcp := &net.TCPAddr{IP: net.ParseIP("2001:db8::9"), Port: 514}
	if got := HostFromAddr(tcp); got != "2001:db8::9" {
		t.Fatalf("tcp host %q", got)
	}
	if got := IPFromAddr(tcp); got == nil || !got.Equal(net.ParseIP("2001:db8::9")) {
		t.Fatalf("tcp ip %v", got)
	}
}
