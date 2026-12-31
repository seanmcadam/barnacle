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

type plainAddr string

func (a plainAddr) Network() string { return "plain" }
func (a plainAddr) String() string  { return string(a) }

func TestAddressParseEdges(t *testing.T) {
	cases := []struct {
		in, host, literal string
	}{
		{in: "", host: "", literal: ""},
		{in: "   ", host: "", literal: ""},
		{in: "[2001:db8::1]", host: "2001:db8::1", literal: "2001:db8::1"},
		{in: "[2001:db8::1]:443", host: "2001:db8::1", literal: "2001:db8::1"},
		{in: "fe80::1%eth0", host: "fe80::1%eth0", literal: "fe80::1%eth0"},
		{in: "[fe80::1%eth0]", host: "fe80::1%eth0", literal: "fe80::1%eth0"},
		{in: "[fe80::1%eth0]:22", host: "fe80::1%eth0", literal: "fe80::1%eth0"},
		{in: "[]", host: "", literal: ""},
	}
	for _, tc := range cases {
		if got := Host(tc.in); got != tc.host {
			t.Errorf("Host(%q) = %q, want %q", tc.in, got, tc.host)
		}
		if got := Literal(tc.in); got != tc.literal {
			t.Errorf("Literal(%q) = %q, want %q", tc.in, got, tc.literal)
		}
	}

	if got := HostFromAddr(plainAddr("192.0.2.8")); got != "192.0.2.8" {
		t.Fatalf("host without port %q", got)
	}
	if got := IPFromAddr(plainAddr("gateway.example")); got != nil {
		t.Fatalf("hostname ip %v", got)
	}
	if got := IPFromAddr(plainAddr("192.0.2.8")); got == nil || !got.Equal(net.ParseIP("192.0.2.8")) {
		t.Fatalf("literal without port %v", got)
	}

	if ip, ok := CanonicalOK("192.0.2.1"); !ok || ip != "192.0.2.1" {
		t.Fatalf("CanonicalOK %q %v", ip, ok)
	}

	if family, ok := FamilyFromIPs([]net.IP{nil, net.ParseIP("2001:db8::10")}); !ok || family != "-6" {
		t.Fatalf("nil plus ipv6 = %s %v", family, ok)
	}
	if family, ok := FamilyFromIPs([]net.IP{nil}); ok || family != "" {
		t.Fatalf("only nil = %s %v", family, ok)
	}
}
