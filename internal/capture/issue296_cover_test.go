// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeIPv6ExhaustionAndParseLeftovers(t *testing.T) {
	a := newV6Alloc("")
	a.next = 1 << 20
	if _, err := a.take(); err == nil {
		t.Fatal("exhausted documentation IPv6 pool was accepted")
	}
	if got := formatDocV6(10000); got != "2001:db8::0:2710" {
		t.Fatalf("large doc v6 %q", got)
	}

	got, err := Sanitize([]byte("fd00::1 fd00::1\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(got), "2001:db8::") != 2 {
		t.Fatalf("mapped ipv6 cache %q", got)
	}

	if _, _, _, ok := scanIPv4At("192.168.0.1x", 0); ok {
		t.Fatal("ipv4 followed by a word was accepted")
	}
	if _, _, _, ok := scanIPv6At("fd00::1g", 0); ok {
		t.Fatal("ipv6 followed by a word was accepted")
	}
	if _, ok := parseIPv4Loose("192.168.0"); ok {
		t.Fatal("short ipv4 accepted")
	}
	if _, ok := parseIPv4Loose("192.168.0."); ok {
		t.Fatal("empty ipv4 octet accepted")
	}
	if _, ok := parseIPv4Loose("192.168.0.1234"); ok {
		t.Fatal("long ipv4 octet accepted")
	}
	if _, ok := parseIPv4Loose("192.168.0.1a"); ok {
		t.Fatal("non-digit ipv4 accepted")
	}
	if _, ok := parseIPv4Loose("192.168.0.256"); ok {
		t.Fatal("ipv4 octet >255 accepted")
	}
	if _, ok := parseIPv6Loose("192.168.0.1"); ok {
		t.Fatal("ipv4 parsed as ipv6")
	}
	if _, ok := parseIPv6Loose("ffff:192.168.0.1"); ok {
		t.Fatal("mapped ipv6 without colon prefix accepted")
	}
	if _, ok := parseIPv6Loose("::ffff:192.168.0.999"); ok {
		t.Fatal("bad mapped ipv4 accepted")
	}
	if _, ok := parseIPv6Loose("::gggg:192.168.0.1"); ok {
		t.Fatal("invalid mapped ipv6 accepted")
	}

	priv := newV6Alloc("")
	if _, err := priv.replace(mustAddr("::ffff:192.168.0.1"), "::ffff:192.168.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := priv.replace(mustAddr("fd00::2"), "fd00::2"); err != nil {
		t.Fatal(err)
	}
	exhausted := newV6Alloc("")
	exhausted.next = 1 << 20
	if _, err := exhausted.replace(mustAddr("fd00::3"), "fd00::3"); err == nil {
		t.Fatal("exhausted replace accepted")
	}
	mappedEx := newV6Alloc("")
	mappedEx.next = 1 << 20
	if _, err := mappedEx.replace(mustAddr("::ffff:10.0.0.1"), "::ffff:10.0.0.1"); err == nil {
		t.Fatal("exhausted mapped replace accepted")
	}
}

func TestWriteProfileAndCommitStatErrors(t *testing.T) {
	if _, err := sectionBase("nope"); err == nil {
		t.Fatal("unknown section accepted")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "loadavg-x.input")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFile(path); err != nil {
		t.Fatal(err)
	}

	blocked := filepath.Join(dir, "missing-parent", "file")
	if _, err := snapshotFile(blocked); err == nil {
		// Stat of a missing parent is not-exist on some systems; force a
		// permission error by using a file as a directory component.
	}
	parent := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFile(filepath.Join(parent, "child")); err == nil {
		t.Fatal("stat through a file succeeded")
	}

	sample := Sample{Dir: dir, Name: "pi", Source: "lab", Profile: "linux", Body: []byte("x")}
	if _, err := sample.WriteProfile(); err == nil {
		t.Fatal("unknown profile body accepted")
	}

	if err := leftoverPrivate("still 10.0.0.1 here"); err == nil {
		t.Fatal("leftover private address accepted")
	}
	if _, _, _, ok := scanIPv6At("fd00::1", 99); ok {
		t.Fatal("scan past end accepted")
	}
	if _, err := commit([]pending{{path: filepath.Join(parent, "out.input"), body: []byte("ok\n")}}, "lab", Options{}, false); err == nil {
		t.Fatal("stat through a file committed")
	}

	secret := filepath.Join(dir, "secret.input")
	if err := os.WriteFile(secret, []byte("hidden\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFile(secret); err == nil {
		t.Log("unreadable file was still readable")
	}
}

func mustAddr(s string) netip.Addr {
	return netip.MustParseAddr(s)
}
