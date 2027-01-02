// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestLiteralIdentity(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"192.0.2.1:161", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		{"[2001:db8::1]:9200", "2001:db8::1"},
		{"gateway.example", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := LiteralIdentity(tc.in); got != tc.want {
			t.Errorf("LiteralIdentity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveIdentityPrefersIPv4(t *testing.T) {
	got, err := ResolveIdentity(context.Background(), "dns.example", func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network != "ip" || host != "dns.example" {
			return nil, errors.New("unexpected lookup")
		}
		return []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.10")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "192.0.2.10" {
		t.Fatalf("got %q", got)
	}
}

func TestSampleTarget(t *testing.T) {
	if got := SampleTarget("192.0.2.53", "wan"); got != "192.0.2.53" {
		t.Fatalf("identity %q", got)
	}
	if got := SampleTarget("", "wan"); got != "wan" {
		t.Fatalf("fallback %q", got)
	}
}

func TestURLIdentity(t *testing.T) {
	if got := URLIdentity("https://192.0.2.8:8443/status"); got != "192.0.2.8" {
		t.Fatalf("got %q", got)
	}
	if got := URLIdentity("https://web/index.html"); got != "web" {
		t.Fatalf("got %q", got)
	}
	if got := URLIdentity("http://[::1"); got != "" {
		t.Fatalf("bad url identity %q", got)
	}
}

func TestResolveIdentityErrors(t *testing.T) {
	if _, err := ResolveIdentity(context.Background(), ":", nil); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, err := ResolveIdentity(context.Background(), "dns.example", func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("lookup failed")
	}); err == nil {
		t.Fatal("lookup error ignored")
	}
	if _, err := ResolveIdentity(context.Background(), "dns.example", func(context.Context, string, string) ([]net.IP, error) {
		return nil, nil
	}); err == nil {
		t.Fatal("empty address list accepted")
	}
	got, err := ResolveIdentity(context.Background(), "192.0.2.10:53", nil)
	if err != nil || got != "192.0.2.10" {
		t.Fatalf("literal = %q %v", got, err)
	}
	got, err = ResolveIdentity(context.Background(), "localhost", nil)
	if err != nil || got == "" {
		t.Fatalf("localhost = %q %v", got, err)
	}
}
