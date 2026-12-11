// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package dns

import (
	"errors"
	"net"
	"testing"
)

func TestServerAddr(t *testing.T) {
	cases := []struct {
		in   string
		out  string
		fail bool
	}{
		{in: "192.0.2.53", out: "192.0.2.53:53"},
		{in: "192.0.2.53:5353", out: "192.0.2.53:5353"},
		{in: "[2001:db8::1]:53", out: "[2001:db8::1]:53"},
		{in: "dns.example", out: "dns.example:53"},
		{in: "", fail: true},
		{in: "192.0.2.53:0", fail: true},
		{in: "192.0.2.53:nope", fail: true},
	}
	for _, tc := range cases {
		got, err := serverAddr(tc.in)
		if tc.fail {
			if err == nil {
				t.Fatalf("%q accepted as %s", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.out {
			t.Fatalf("%q = %s %v", tc.in, got, err)
		}
	}
}

func TestQueryNetwork(t *testing.T) {
	if queryNetwork("192.0.2.53:53") != "udp4" || queryNetwork("dns.example:53") != "udp4" {
		t.Fatal("ipv4 or hostname")
	}
	if queryNetwork("[2001:db8::1]:53") != "udp6" {
		t.Fatal("ipv6")
	}
}

func TestNotFound(t *testing.T) {
	answer, err := notFound(&net.DNSError{IsNotFound: true})
	if err != nil || !answer.NXDOMAIN {
		t.Fatalf("nxdomain = %+v %v", answer, err)
	}
	if _, err := notFound(errors.New("timeout")); err == nil {
		t.Fatal("transport error became NXDOMAIN")
	}
}
