// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestSanitizeIdentities(t *testing.T) {
	in := []byte("host nas.lan user lonvick at 10.9.8.7 and 192.0.2.5 mac aa:bb:cc:dd:ee:ff fe80::1\n" +
		`{"serial_number":"ABC123","hostname":"nas.lan"}` + "\n")
	got, err := Sanitize(in, Options{Hostnames: []string{"ignored"}, Usernames: []string{"lonvick"}})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, banned := range []string{"nas.lan", "lonvick", "10.9.8.7", "aa:bb:cc:dd:ee:ff", "fe80::1", "ABC123"} {
		if strings.Contains(text, banned) {
			t.Fatalf("still has %s\n%s", banned, text)
		}
	}
	for _, want := range []string{"192.0.2.5", "192.0.2.10", "02:00:00:00:00:01", "2001:db8::10", `"REDACTED"`, "host.example", "user"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s\n%s", want, text)
		}
	}
}

func TestSanitizeRefusesSecret(t *testing.T) {
	_, err := Sanitize([]byte("note password=hunter2\n"), Options{})
	if err == nil {
		t.Fatal("password was accepted")
	}
	_, err = Sanitize([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), Options{})
	if err == nil {
		t.Fatal("private key was accepted")
	}
}

func TestWriteSyslog(t *testing.T) {
	dir := t.TempDir()
	sample := Sample{
		Dir:       dir,
		Name:      "pi",
		Source:    "home NAS, Debian 12",
		Usernames: []string{"lonvick"},
		Body:      []byte("<34>Oct 11 22:14:15 nas.lan su: hello 10.1.2.3 for lonvick\n"),
	}
	paths, err := sample.WriteSyslog()
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || filepath.Base(paths[0]) != "syslog-pi.input" {
		t.Fatalf("paths %v", paths)
	}
	source, body, err := testutil.ReadInput(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if source != "home NAS, Debian 12" {
		t.Fatalf("source %q", source)
	}
	if bytes.Contains(body, []byte("10.1.2.3")) || bytes.Contains(body, []byte("lonvick")) || bytes.Contains(body, []byte("nas.lan")) {
		t.Fatalf("body %s", body)
	}
	secret := sample
	secret.Body = []byte("<34>Oct 11 22:14:15 host su: password=nope\n")
	if _, err := secret.WriteSyslog(); err == nil {
		t.Fatal("secret syslog was written")
	}
	if _, err := os.Stat(filepath.Join(dir, "syslog-pi.input")); err != nil {
		t.Fatal(err)
	}
	again := sample
	if _, err := again.WriteSyslog(); err == nil {
		t.Fatal("overwrite without force")
	}
}

func TestWriteProfileAndSmart(t *testing.T) {
	dir := t.TempDir()
	batch := []byte(strings.Join([]string{
		"---barnacle-loadavg---",
		"0.50 0.25 0.10 2/100 1234",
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
	sample := Sample{
		Dir:     dir,
		Name:    "pi",
		Source:  "home PC, Debian 12",
		Profile: "linux",
		Body:    batch,
	}
	paths, err := sample.WriteProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 5 {
		t.Fatalf("paths %v", paths)
	}
	for _, base := range []string{"loadavg-pi.input", "proc-stat-pi.input", "meminfo-pi.input", "netdev-pi.input", "df-pi.input"} {
		if _, err := os.Stat(filepath.Join(dir, base)); err != nil {
			t.Fatal(err)
		}
	}
	smart := Sample{
		Dir:    dir,
		Name:   "pi",
		Source: "home PC disk, Debian 12",
		Body:   []byte(`{"device":{"name":"/dev/sda","protocol":"ATA"},"serial_number":"ABC123","smart_status":{"passed":true}}`),
	}
	paths, err = smart.WriteSmart()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(paths[0]) != "smart-ata-pi.input" {
		t.Fatalf("paths %v", paths)
	}
	_, body, err := testutil.ReadInput(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("ABC123")) || !bytes.Contains(body, []byte("REDACTED")) {
		t.Fatalf("body %s", body)
	}
	nvme := smart
	nvme.Name = "nv"
	nvme.Body = []byte(`{"device":{"name":"/dev/nvme0","protocol":"NVMe"},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":30,"available_spare":100,"available_spare_threshold":10,"percentage_used":1,"power_on_hours":4,"media_errors":0,"num_err_log_entries":0},"smart_status":{"passed":true}}`)
	paths, err = nvme.WriteSmart()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(paths[0]) != "smart-nvme-nv.input" {
		t.Fatalf("paths %v", paths)
	}
}

func TestSyslogFromLogsHTML(t *testing.T) {
	page := []byte(`<table id="syslog"><tbody>
<tr><td>2026 12 12 (Sat) 13:59:01</td><td>mint</td><td>user</td><td>notice</td><td>barnacle-capture</td></tr>
</tbody></table>`)
	got, err := SyslogFromLogsHTML(page)
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if text != "<13>1 2026-12-12T13:59:01Z mint - - - - barnacle-capture" {
		t.Fatalf("%s", text)
	}
	again, err := SyslogFromLogsHTML(page)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != text {
		t.Fatalf("second capture %s", again)
	}
	empty := []byte(`<table id="syslog"><tbody><tr><td colspan="5">No syslog messages.</td></tr></tbody></table>`)
	if _, err := SyslogFromLogsHTML(empty); err == nil {
		t.Fatal("empty table was accepted")
	}
}

func TestSyslogFromLogsHTMLErrors(t *testing.T) {
	cases := []struct {
		name string
		page string
	}{
		{name: "no table", page: `<html></html>`},
		{name: "no row", page: `<table id="syslog"><tbody></tbody></table>`},
		{name: "truncated row", page: `<table id="syslog"><tbody><tr><td>2026 12 12 (Sat) 13:59:01</td>`},
		{name: "short row", page: `<table id="syslog"><tbody><tr><td>2026 12 12 (Sat) 13:59:01</td><td>mint</td></tr></tbody></table>`},
		{name: "bad facility", page: `<table id="syslog"><tbody><tr><td>2026 12 12 (Sat) 13:59:01</td><td>mint</td><td>nope</td><td>notice</td><td>msg</td></tr></tbody></table>`},
		{name: "bad severity", page: `<table id="syslog"><tbody><tr><td>2026 12 12 (Sat) 13:59:01</td><td>mint</td><td>user</td><td>nope</td><td>msg</td></tr></tbody></table>`},
		{name: "empty message", page: `<table id="syslog"><tbody><tr><td>2026 12 12 (Sat) 13:59:01</td><td>mint</td><td>user</td><td>notice</td><td>   </td></tr></tbody></table>`},
		{name: "bad time", page: `<table id="syslog"><tbody><tr><td>t</td><td>mint</td><td>user</td><td>notice</td><td>msg</td></tr></tbody></table>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SyslogFromLogsHTML([]byte(tc.page)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	got, err := SyslogFromLogsHTML([]byte(`<table id="syslog"><tbody><tr><td>2026 12 12 (Sat) 1:59:01 PM</td><td></td><td>user</td><td>notice</td><td>barnacle-capture</td></tr></tbody></table>`))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "<13>1 2026-12-12T13:59:01Z - - - - - barnacle-capture" {
		t.Fatalf("empty host was not rewritten: %s", got)
	}
	if (SecretError{Why: "password"}).Error() != "capture: refused to write: password" {
		t.Fatal("SecretError text")
	}
}

func TestWriteProfileSecretWritesNothing(t *testing.T) {
	dir := t.TempDir()
	batch := []byte("---barnacle-loadavg---\n0.50 0.25 0.10 2/100 1234\n---barnacle-stat---\ncpu  1 2 3 4\n---barnacle-meminfo---\nMemTotal: 1024 kB\n---barnacle-netdev---\nlo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n---barnacle-df---\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 100 800 12% / password=nope\n")
	sample := Sample{Dir: dir, Name: "pi", Source: "home PC, Debian 12", Profile: "linux", Body: batch}
	if _, err := sample.WriteProfile(); err == nil {
		t.Fatal("secret profile was written")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dir %v", entries)
	}
}
