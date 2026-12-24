// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ping

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/netutil"
)

func TestExecScript(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "args")
	script := filepath.Join(dir, "fping")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + shellQuote(argsPath) + "\necho \"$1\" >/dev/null\nlast=\nfor a in \"$@\"; do last=$a; done\necho \"$last : 1.00 - 3.00\" >&2\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "192.0.2.10",
		Count:   3,
		Period:  200 * time.Millisecond,
		Timeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "192.0.2.10 : 1.00 - 3.00" {
		t.Fatalf("output %q", out)
	}
	got, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "-4\n-C\n3\n-q\n-r\n0\n-p\n200\n-t\n500\n192.0.2.10\n"
	if string(got) != want {
		t.Fatalf("args =\n%s\nwant\n%s", got, want)
	}

	v6, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "2001:db8::10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v6), "2001:db8::10 :") {
		t.Fatalf("v6 output %q", v6)
	}
	got, err = os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(got), "-6\n") {
		t.Fatalf("v6 args =\n%s", got)
	}
}

func TestExecAddressFamily(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "args")
	script := writeFpingScript(t, dir, argsPath)

	cases := []struct {
		name    string
		address string
		lookup  []net.IP
		family  string
		lookups int
	}{
		{name: "ipv4 literal", address: "192.0.2.10", family: "-4"},
		{name: "ipv6 literal", address: "2001:db8::10", family: "-6"},
		{name: "a-only hostname", address: "a-only.example", lookup: []net.IP{net.ParseIP("192.0.2.10")}, family: "-4", lookups: 1},
		{name: "aaaa-only hostname", address: "aaaa-only.example", lookup: []net.IP{net.ParseIP("2001:db8::10")}, family: "-6", lookups: 1},
		{name: "dual-stack hostname", address: "dual.example", lookup: []net.IP{net.ParseIP("2001:db8::10"), net.ParseIP("192.0.2.10")}, family: "-4", lookups: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			execPinger := Exec{
				Path: script,
				LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
					calls++
					if host != tc.address {
						t.Fatalf("lookup host %q", host)
					}
					if tc.lookup == nil {
						t.Fatal("literal target looked up DNS")
					}
					return tc.lookup, nil
				},
			}
			out, err := execPinger.Ping(context.Background(), Spec{
				Address: tc.address,
				Count:   1,
				Period:  time.Millisecond,
				Timeout: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(out), tc.address+" :") {
				t.Fatalf("output %q", out)
			}
			if calls != tc.lookups {
				t.Fatalf("lookups %d, want %d", calls, tc.lookups)
			}
			got, err := os.ReadFile(argsPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(got), tc.family+"\n") {
				t.Fatalf("args =\n%s\nwant family %s", got, tc.family)
			}
			if !strings.HasSuffix(strings.TrimSpace(string(got)), tc.address) {
				t.Fatalf("args =\n%s\nwant target %s", got, tc.address)
			}
		})
	}
}

func TestExecLookupFailure(t *testing.T) {
	dir := t.TempDir()
	script := writeFpingScript(t, dir, filepath.Join(dir, "args"))
	_, err := (Exec{
		Path: script,
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return nil, errors.New("no such host")
		},
	}).Ping(context.Background(), Spec{
		Address: "missing.example",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "resolve missing.example") {
		t.Fatalf("lookup error = %v", err)
	}

	_, err = (Exec{
		Path: script,
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return nil, nil
		},
	}).Ping(context.Background(), Spec{
		Address: "empty.example",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "no addresses") {
		t.Fatalf("empty lookup = %v", err)
	}
}

func TestFamilyFromIPs(t *testing.T) {
	if family, ok := netutil.FamilyFromIPs([]net.IP{net.ParseIP("192.0.2.10")}); !ok || family != "-4" {
		t.Fatalf("a-only = %s %v", family, ok)
	}
	if family, ok := netutil.FamilyFromIPs([]net.IP{net.ParseIP("2001:db8::10")}); !ok || family != "-6" {
		t.Fatalf("aaaa-only = %s %v", family, ok)
	}
	if family, ok := netutil.FamilyFromIPs([]net.IP{net.ParseIP("2001:db8::10"), net.ParseIP("192.0.2.10")}); !ok || family != "-4" {
		t.Fatalf("dual-stack = %s %v", family, ok)
	}
	if family, ok := netutil.FamilyFromIPs(nil); ok || family != "" {
		t.Fatalf("empty = %s %v", family, ok)
	}
}

func TestExecFailures(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fping")
	body := "#!/bin/sh\necho 'fping: unknown' >&2\nexit 3\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("exit 3 returned nil")
	}
	if _, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("empty address returned nil")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Exec{Path: script}).Ping(ctx, Spec{
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("cancelled ping returned nil")
	}
	if _, err := (Exec{Path: filepath.Join(dir, "missing")}).Ping(context.Background(), Spec{
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("missing binary returned nil")
	}
}

func writeFpingScript(t *testing.T, dir, argsPath string) string {
	t.Helper()
	script := filepath.Join(dir, "fping")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + shellQuote(argsPath) + "\nlast=\nfor a in \"$@\"; do last=$a; done\necho \"$last : 1.00\" >&2\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

func shellQuote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
}
