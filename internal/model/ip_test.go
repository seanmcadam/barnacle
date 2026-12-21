// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package model_test

import (
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestCanonicalIP(t *testing.T) {
	t.Run("canonical: 192.0.2.1 stays 192.0.2.1", func(t *testing.T) {
		got, err := model.CanonicalIP("192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if got != "192.0.2.1" {
			t.Fatalf("CanonicalIP(192.0.2.1) = %q", got)
		}
	})

	t.Run("canonical: two spellings of one IPv6 address return the same key", func(t *testing.T) {
		spellings := []string{
			"2001:db8::1",
			"2001:0db8:0000:0000:0000:0000:0000:0001",
			"2001:DB8::1",
			"2001:db8:0:0:0:0:0:1",
			"2001:0DB8:0:0:0:0:0:1",
		}
		want := "2001:db8::1"
		for _, spelling := range spellings {
			got, err := model.CanonicalIP(spelling)
			if err != nil {
				t.Fatalf("CanonicalIP(%q): %v", spelling, err)
			}
			if got != want {
				t.Fatalf("CanonicalIP(%q) = %q, want %q", spelling, got, want)
			}
		}
	})

	t.Run("canonical: a hostname is rejected as a store key", func(t *testing.T) {
		for _, host := range []string{"gateway", "gateway.example", "localhost", "example.com"} {
			got, err := model.CanonicalIP(host)
			if err == nil {
				t.Fatalf("CanonicalIP(%q) = %q, want error", host, got)
			}
			if got != "" {
				t.Fatalf("CanonicalIP(%q) returned %q with error", host, got)
			}
			if !strings.Contains(err.Error(), host) {
				t.Fatalf("CanonicalIP(%q) error %q does not name the input", host, err)
			}
		}
	})
}

func TestCanonicalIPValid(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"0.0.0.0", "0.0.0.0"},
		{"127.0.0.1", "127.0.0.1"},
		{"255.255.255.255", "255.255.255.255"},
		{"::1", "::1"},
		{"::", "::"},
		{"0:0:0:0:0:0:0:1", "::1"},
		{"0000:0000:0000:0000:0000:0000:0000:0001", "::1"},
		{"2001:db8::", "2001:db8::"},
		{"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
		{"2001:db8::0:1:0:0:1", "2001:db8::1:0:0:1"},
		{"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
		{"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
		{"2001:db8:85a3::8a2e:370:7334", "2001:db8:85a3::8a2e:370:7334"},
		{"2001:db8:0000:0000:0000:ff00:0042:8329", "2001:db8::ff00:42:8329"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"::ffff:c000:201", "192.0.2.1"},
		{"::ffff:c000:0201", "192.0.2.1"},
		{"0:0:0:0:0:ffff:192.0.2.1", "192.0.2.1"},
		{"::FFFF:192.0.2.1", "192.0.2.1"},
		{"::ffff:0.0.0.0", "0.0.0.0"},
		{"::ffff:255.255.255.255", "255.255.255.255"},
		{"::ffff:192.0.2.1%eth0", "192.0.2.1"},
		{"::192.0.2.1", "::c000:201"},
		{"::c000:201", "::c000:201"},
		{"64:ff9b::192.0.2.1", "64:ff9b::c000:201"},
		{"::ffff:0:192.0.2.1", "::ffff:0:c000:201"},
		{"fe80::1", "fe80::1"},
		{"fe80::1%eth0", "fe80::1%eth0"},
		{"FE80::1%eth0", "fe80::1%eth0"},
		{"fe80:0000:0000:0000:0000:0000:0000:0001%eth0", "fe80::1%eth0"},
		{"fe80::1%1", "fe80::1%1"},
		{"FE80::1%ETH0", "fe80::1%ETH0"},
		{"::1%lo", "::1%lo"},
	}
	for _, tc := range cases {
		got, err := model.CanonicalIP(tc.in)
		if err != nil {
			t.Errorf("CanonicalIP(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CanonicalIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
		again, err := model.CanonicalIP(got)
		if err != nil {
			t.Errorf("CanonicalIP(%q) of canonical form: %v", got, err)
			continue
		}
		if again != got {
			t.Errorf("CanonicalIP is not idempotent: %q -> %q -> %q", tc.in, got, again)
		}
	}
}

func TestCanonicalIPMappedEqualsIPv4(t *testing.T) {
	v4, err := model.CanonicalIP("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := model.CanonicalIP("::ffff:192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if v4 != mapped {
		t.Fatalf("mapped key %q != IPv4 key %q", mapped, v4)
	}
}

func TestCanonicalIPZonesStayDistinct(t *testing.T) {
	a, err := model.CanonicalIP("fe80::1%eth0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := model.CanonicalIP("fe80::1%eth1")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := model.CanonicalIP("fe80::1")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("zones collapsed: %q", a)
	}
	if a == plain || b == plain {
		t.Fatalf("zoned key matched unzoned %q", plain)
	}
}

func TestCanonicalIPInvalid(t *testing.T) {
	invalid := []string{
		"",
		" ",
		" 192.0.2.1",
		"192.0.2.1 ",
		"gateway",
		"gateway.example",
		"localhost",
		"192.0.2.1/24",
		"192.0.2.1:80",
		"[2001:db8::1]",
		"[2001:db8::1]:80",
		"192.000.002.001",
		"192.0.2.01",
		"::ffff:192.000.2.1",
		"192.0.2.1%eth0",
		"fe80::1%",
		"1.2.3.4.5",
		"256.0.0.1",
		"0xC0.0.2.1",
		"192.0.2.1.",
		".192.0.2.1",
		"2001:db8:",
		"2001:db8",
		"2001:db8:::1",
		"gggg::1",
		"192.0.2",
		"http://192.0.2.1",
	}
	for _, in := range invalid {
		got, err := model.CanonicalIP(in)
		if err == nil {
			t.Errorf("CanonicalIP(%q) = %q, want error", in, got)
			continue
		}
		if got != "" {
			t.Errorf("CanonicalIP(%q) returned %q with error", in, got)
		}
	}
}
