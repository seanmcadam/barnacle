// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestSampleReadyAndWriteErrors(t *testing.T) {
	dir := t.TempDir()
	good := Sample{Dir: dir, Name: "pi", Source: "home PC, Debian 12", Profile: "linux", Body: []byte("x")}

	emptyDir := good
	emptyDir.Dir = ""
	if _, err := emptyDir.WriteSyslog(); err == nil {
		t.Fatal("empty directory accepted")
	}
	badName := good
	badName.Name = "NOPE"
	if _, err := badName.WriteSmart(); err == nil {
		t.Fatal("bad name accepted")
	}
	emptySource := good
	emptySource.Source = "  "
	if _, err := emptySource.WriteProfile(); err == nil {
		t.Fatal("empty source accepted")
	}
	multi := good
	multi.Source = "two\nlines"
	if _, err := multi.WriteSyslog(); err == nil {
		t.Fatal("multiline source accepted")
	}

	badProfile := good
	badProfile.Profile = "plan9"
	if _, err := badProfile.WriteProfile(); err == nil {
		t.Fatal("unknown profile accepted")
	}

	missing := good
	missing.Body = []byte("---barnacle-loadavg---\n0.50 0.25 0.10 2/100 1234\n")
	if _, err := missing.WriteProfile(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing section %v", err)
	}

	badParse := good
	badParse.Body = []byte(strings.Join([]string{
		"---barnacle-loadavg---",
		"not-a-load",
		"---barnacle-stat---",
		"cpu  1 2 3 4",
		"---barnacle-meminfo---",
		"MemTotal: 1024 kB",
		"---barnacle-netdev---",
		"lo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
		"---barnacle-df---",
		"Filesystem 1024-blocks Used Available Capacity Mounted on",
		"/dev/sda1 1000 100 800 12% /",
		"",
	}, "\n"))
	if _, err := badParse.WriteProfile(); err == nil {
		t.Fatal("malformed loadavg was written")
	}

	smart := good
	smart.Body = []byte("not-json\n")
	if _, err := smart.WriteSmart(); err == nil {
		t.Fatal("malformed smartctl was written")
	}
	secretSmart := good
	secretSmart.Body = []byte(`{"device":{"name":"/dev/sda"},"smart_status":{"passed":true},"note":"password"}`)
	if _, err := secretSmart.WriteSmart(); err == nil {
		t.Fatal("secret smart was written")
	}

	syslog := good
	syslog.Body = []byte("not syslog\n")
	if _, err := syslog.WriteSyslog(); err == nil {
		t.Fatal("malformed syslog was written")
	}
}

func TestWriteMacOSAndWindowsProfiles(t *testing.T) {
	dir := t.TempDir()
	mac := Sample{
		Dir: dir, Name: "mac", Source: "home Mac, macOS", Profile: "macos",
		Body: []byte(strings.Join([]string{
			"---barnacle-sysctl---",
			"8",
			"17179869184",
			"16384",
			"{ 1.25 0.5 0.25 }",
			"---barnacle-vmstat---",
			"Mach Virtual Memory Statistics: (page size of 16384 bytes)",
			"Pages free:                               1000.",
			"Pages speculative:                        40.",
			"---barnacle-df---",
			"Filesystem 512-blocks Used Available Capacity Mounted on",
			"/dev/disk1s1 2000 800 1000 45% /",
			"---barnacle-netstat---",
			"Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll",
			"en0        1500  <Link#6>    00:00:00:00:00:00  200     1       3000      150     2       4000     0",
			"",
		}, "\n")),
	}
	paths, err := mac.WriteProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 4 {
		t.Fatalf("macos paths %v", paths)
	}

	win := Sample{
		Dir: dir, Name: "win", Source: "home PC, Windows", Profile: "windows",
		Body: []byte("cpu.load=12\nmem.total_kb=16777216\nmem.free_kb=8388608\ndisk.id=C: disk.size=512000000000 disk.free=256000000000\nnet.id=Ethernet net.in=1000 net.out=2000\n"),
	}
	paths, err = win.WriteProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || filepath.Base(paths[0]) != "cim-win.input" {
		t.Fatalf("windows paths %v", paths)
	}
}

func TestSanitizeLeftoversAndLimits(t *testing.T) {
	if _, err := Sanitize(make([]byte, maxCapture+1), Options{}); err == nil {
		t.Fatal("oversized input accepted")
	}
	got, err := Sanitize([]byte("keep 00:00:00:00:00:00 and ff:ff:ff:ff:ff:ff and 02:00:00:00:00:09\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, keep := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "02:00:00:00:00:09"} {
		if !strings.Contains(text, keep) {
			t.Fatalf("rewrote reserved mac %s: %q", keep, text)
		}
	}

	var macs strings.Builder
	for i := 0; i < 256; i++ {
		macs.WriteString("aa:bb:cc:dd:ee:ff ")
	}
	got, err = Sanitize([]byte(macs.String()), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "aa:bb:cc:dd:ee:ff") {
		t.Fatal("mac remained after wrap")
	}

	got, err = Sanitize([]byte("host box and Box and x and 192.0.2.9 localhost host.example a.example.com\n"), Options{
		Hostnames: []string{"box", "Box", "x", "192.0.2.9", "host"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(got)), "box") {
		t.Fatalf("hostname remained %q", got)
	}
	got, err = Sanitize([]byte("cpu.load=12 nas.lan\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "cpu.load=12") || strings.Contains(string(got), "nas.lan") {
		t.Fatalf("cim key rewritten or hostname kept: %q", got)
	}

	if _, err := Sanitize([]byte("aa:bb:cc:dd:ee:ff password stays\n"), Options{}); err == nil {
		t.Fatal("secret after mac replace was accepted")
	}

	var priv strings.Builder
	for a := 0; a < 3; a++ {
		for host := 1; host < 255; host++ {
			priv.WriteString("10.")
			priv.WriteByte(byte('0' + a))
			priv.WriteString(".0.")
			priv.WriteString(strconv.Itoa(host))
			priv.WriteByte('\n')
		}
	}
	if _, err := Sanitize([]byte(priv.String()), Options{}); err == nil {
		t.Fatal("exhausted documentation IPv4 pool was accepted")
	}
}

func TestCommitSourceAndPathErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "loadavg-x.input")
	if _, err := commit([]pending{{path: path, body: []byte("body\n")}}, "password note", Options{}, false); err == nil {
		t.Fatal("secret source accepted")
	}
	if _, err := commit([]pending{{path: path, body: []byte("body\n")}}, "192.168.0.1", Options{}, false); err != nil {
		// private address in source is rewritten, so this should succeed
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := commit([]pending{{path: path, body: []byte("body")}}, "\n", Options{}, false); err == nil {
		t.Fatal("source that redacts to empty accepted")
	}

	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := commit([]pending{{path: path, body: []byte("new\n")}}, "home PC, Debian 12", Options{}, false); err == nil {
		t.Fatal("existing file overwritten without force")
	}

	blocked := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocked, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := commit([]pending{{path: filepath.Join(blocked, "child.input"), body: []byte("x\n")}}, "home PC, Debian 12", Options{}, true); err == nil {
		t.Fatal("mkdir under a file succeeded")
	}

	if _, err := sectionBase("nope"); err == nil {
		t.Fatal("unknown section accepted")
	}
	if _, err := snapshotFile(filepath.Join(dir, "missing")); err != nil {
		t.Fatal(err)
	}
}

func TestTableCellsStopsOnTruncatedCell(t *testing.T) {
	if cells := tableCells(`<tr><td>open`); len(cells) != 0 {
		t.Fatalf("cells %v", cells)
	}
}
