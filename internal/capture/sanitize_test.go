// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestSanitizeHexIPv4MappedIPv6(t *testing.T) {
	cases := []string{
		"::ffff:c0a8:1\n",
		"::ffff:c0a8:0001\n",
		"::FFFF:C0A8:1\n",
		"0:0:0:0:0:ffff:c0a8:1\n",
		"::ffff:c0a8:1 extra\n",
	}
	for _, in := range cases {
		got, err := Sanitize([]byte(in), Options{})
		if err != nil {
			t.Fatalf("Sanitize(%q): %v", in, err)
		}
		text := string(got)
		for _, banned := range []string{"c0a8:1", "c0a8:0001", "C0A8:1", "192.168.0.1"} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(banned)) {
				t.Fatalf("Sanitize(%q) still has %s: %q", in, banned, text)
			}
		}
		if !strings.Contains(text, "2001:db8::") {
			t.Fatalf("Sanitize(%q) missing documentation IPv6: %q", in, text)
		}
	}
}

func TestSanitizeDottedIPv4MappedIPv6(t *testing.T) {
	got, err := Sanitize([]byte("::ffff:192.168.0.1\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if strings.Contains(text, "192.168.0.1") {
		t.Fatalf("mapped private address remained: %q", text)
	}
	if strings.Contains(text, "10.0.2.10") {
		t.Fatalf("mapped address was split: %q", text)
	}
}

func TestSanitizeZeroPaddedIPv4(t *testing.T) {
	cases := []struct {
		in     string
		banned string
	}{
		{"192.168.001.010\n", "192.168.001.010"},
		{"192.168.1.010\n", "192.168.1.010"},
		{"010.000.000.001\n", "010.000.000.001"},
		{"010.0.0.1\n", "010.0.0.1"},
		{"169.254.001.001\n", "169.254.001.001"},
	}
	for _, tc := range cases {
		got, err := Sanitize([]byte(tc.in), Options{})
		if err != nil {
			t.Fatalf("Sanitize(%q): %v", tc.in, err)
		}
		text := string(got)
		if strings.Contains(text, tc.banned) {
			t.Fatalf("zero-padded address remained: %q", text)
		}
		if !strings.Contains(text, "192.0.2.") {
			t.Fatalf("Sanitize(%q) = %q", tc.in, text)
		}
	}
}

func TestSanitizeZeroPaddedMappedIPv4(t *testing.T) {
	got, err := Sanitize([]byte("::ffff:192.168.001.010\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if strings.Contains(text, "192.168.001.010") || strings.Contains(text, "192.168.1.10") {
		t.Fatalf("padded mapped address remained: %q", text)
	}
}

func TestSanitizeReplacementAvoidsExistingDocumentationAddress(t *testing.T) {
	got, err := Sanitize([]byte("10.0.0.1 192.0.2.10\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "192.0.2.11 192.0.2.10\n" {
		t.Fatalf("got %q", got)
	}

	got, err = Sanitize([]byte("192.0.2.10 10.0.0.1\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "192.0.2.10 192.0.2.11\n" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeReplacementSkipsOccupiedDocumentationRange(t *testing.T) {
	var in strings.Builder
	for host := 10; host <= 20; host++ {
		fmt.Fprintf(&in, "192.0.2.%d ", host)
	}
	in.WriteString("10.1.2.3\n")
	got, err := Sanitize([]byte(in.String()), Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if strings.Contains(text, "10.1.2.3") {
		t.Fatalf("private address remained: %q", text)
	}
	if !strings.Contains(text, "192.0.2.21") {
		t.Fatalf("expected skip to 192.0.2.21, got %q", text)
	}
	if strings.Count(text, "192.0.2.21") != 1 {
		t.Fatalf("replacement collided: %q", text)
	}
}

func TestSanitizeDoesNotClampDistinctPrivateAddresses(t *testing.T) {
	var in strings.Builder
	want := 250
	n := 0
	for a := 0; a < 2 && n < want; a++ {
		for host := 1; host < 255 && n < want; host++ {
			fmt.Fprintf(&in, "10.0.%d.%d\n", a, host)
			n++
		}
	}
	got, err := Sanitize([]byte(in.String()), Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	seen := map[string]int{}
	forEachAddr(text, func(addr netip.Addr) {
		if addr.Is4() {
			seen[addr.String()]++
		}
	})
	if len(seen) != want {
		t.Fatalf("unique replacements %d, want %d", len(seen), want)
	}
	for addr, count := range seen {
		if count != 1 {
			t.Fatalf("%s appeared %d times", addr, count)
		}
		parsed := netip.MustParseAddr(addr)
		if !isDocV4(parsed) {
			t.Fatalf("non-documentation replacement %s", addr)
		}
	}
	if !strings.Contains(text, "198.51.100.") {
		t.Fatalf("expected spill into 198.51.100.0/24, got tail %q", text[len(text)-80:])
	}
}

func TestSanitizeIPv6ReplacementAvoidsCollision(t *testing.T) {
	got, err := Sanitize([]byte("fe80::1 2001:db8::10\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "2001:db8::11 2001:db8::10\n" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeRepeatedAddressesShareReplacement(t *testing.T) {
	got, err := Sanitize([]byte("192.168.001.010 and 192.168.1.10\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "192.0.2.10 and 192.0.2.10\n" {
		t.Fatalf("got %q", got)
	}

	got, err = Sanitize([]byte("::ffff:c0a8:1 ::ffff:192.168.0.1\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "2001:db8::10 2001:db8::10\n" {
		t.Fatalf("got %q", got)
	}
}

func TestSanitizeKeepsDocumentationAndLoopbackMapped(t *testing.T) {
	in := "192.0.2.5 ::ffff:192.0.2.5 ::ffff:7f00:1 127.0.0.1 ::1\n"
	got, err := Sanitize([]byte(in), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != in {
		t.Fatalf("got %q", got)
	}
}

func TestLeftoverPrivateCatchesMappedAndPadded(t *testing.T) {
	for _, in := range []string{
		"::ffff:c0a8:1\n",
		"192.168.001.010\n",
		"::ffff:192.168.001.010\n",
		"fd00::1\n",
		"fe80::1\n",
	} {
		if err := leftoverPrivate(in); err == nil {
			t.Fatalf("leftoverPrivate(%q) = nil", in)
		}
	}
	if err := leftoverPrivate("192.0.2.10 2001:db8::10 ::1\n"); err != nil {
		t.Fatal(err)
	}
}

func TestSanitizeLinkLocalAndUniqueLocal(t *testing.T) {
	got, err := Sanitize([]byte("169.254.1.1 fd00::1 fe80::1\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, banned := range []string{"169.254.1.1", "fd00::1", "fe80::1"} {
		if strings.Contains(text, banned) {
			t.Fatalf("still has %s: %q", banned, text)
		}
	}
}
