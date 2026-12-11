// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package capture turns a real-device sample into a testdata input.
//
// Hostnames, addresses, serial numbers, MAC addresses, and usernames are
// replaced before the file is written. A secret-looking string is a hard
// error and the file is left untouched. The first line of a written input
// is the "# source:" header the golden helper requires.
package capture

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

const maxCapture = 2 << 20

// Options names the identities a sample is allowed to mention.
// Hostnames and Usernames are whole tokens to replace. Addresses in the
// documentation ranges, localhost, and *.example names are left as they are.
type Options struct {
	Hostnames []string
	Usernames []string
}

// SecretError is a string that must not be written into testdata.
type SecretError struct {
	Why string
}

func (e SecretError) Error() string {
	return "capture: refused to write: " + e.Why
}

var (
	jsonSecretKey = regexp.MustCompile(`(?i)"(serial_number|serial|wwn|lu_wwn_device_id|wwn_id|username|user_name|hostname|host_name)"(\s*:\s*)"(?:\\.|[^"\\])*"`)
	macRE         = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b`)
	ipv4RE        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6RE        = regexp.MustCompile(`(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f:]{0,}|::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{0,4}|::`)
	fqdnRE        = regexp.MustCompile(`\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b`)
	secretRE      = []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN`),
		regexp.MustCompile(`(?i)private[_ -]?key`),
		regexp.MustCompile(`(?i)\bpassword\b`),
		regexp.MustCompile(`(?i)\bpasswd\b`),
		regexp.MustCompile(`(?i)\bsecret\b`),
		regexp.MustCompile(`(?i)api[_-]?key`),
		regexp.MustCompile(`(?i)\bauthorization\s*:`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?i)secret_access_key`),
	}
)

var (
	docV4 = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	docV6 = netip.MustParsePrefix("2001:db8::/32")
)

// Sanitize replaces identities and returns an error when a secret remains
// or a private address could not be rewritten.
func Sanitize(in []byte, opt Options) ([]byte, error) {
	if len(in) > maxCapture {
		return nil, fmt.Errorf("capture: input is %d bytes", len(in))
	}
	s := string(in)
	s = replaceTokens(s, opt.Hostnames, "host")
	s = replaceTokens(s, opt.Usernames, "user")
	s = jsonSecretKey.ReplaceAllString(s, `"${1}"${2}"REDACTED"`)
	s = replaceMACs(s)
	s = replaceIPv4(s)
	s = replaceIPv6(s)
	s = replaceFQDN(s)
	if err := lookSecret(s); err != nil {
		return nil, err
	}
	if err := leftoverPrivate(s); err != nil {
		return nil, err
	}
	return []byte(s), nil
}

func replaceTokens(s string, names []string, repl string) string {
	sorted := append([]string(nil), names...)
	sort.Slice(sorted, func(i, j int) bool {
		return len(sorted[i]) > len(sorted[j])
	})
	seen := map[string]struct{}{}
	for _, name := range sorted {
		name = strings.TrimSpace(name)
		if len(name) < 2 || strings.EqualFold(name, repl) {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if _, err := netip.ParseAddr(name); err == nil {
			continue
		}
		re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\b`)
		s = re.ReplaceAllString(s, repl)
	}
	return s
}

func replaceMACs(s string) string {
	n := 0
	return macRE.ReplaceAllStringFunc(s, func(m string) string {
		plain := strings.ToLower(strings.ReplaceAll(m, "-", ":"))
		if plain == "00:00:00:00:00:00" || plain == "ff:ff:ff:ff:ff:ff" {
			return m
		}
		if strings.HasPrefix(plain, "02:00:00:00:00:") {
			return m
		}
		n++
		if n > 0xfe {
			n = 1
		}
		return fmt.Sprintf("02:00:00:00:00:%02x", n)
	})
}

func replaceIPv4(s string) string {
	next := 10
	mapped := map[string]string{}
	return ipv4RE.ReplaceAllStringFunc(s, func(m string) string {
		addr, err := netip.ParseAddr(m)
		if err != nil || !addr.Is4() {
			return m
		}
		if keepV4(addr) {
			return m
		}
		if repl, ok := mapped[addr.String()]; ok {
			return repl
		}
		repl := fmt.Sprintf("192.0.2.%d", next)
		if next < 254 {
			next++
		}
		mapped[addr.String()] = repl
		return repl
	})
}

func keepV4(addr netip.Addr) bool {
	if addr == netip.MustParseAddr("0.0.0.0") || addr.IsLoopback() {
		return true
	}
	for _, p := range docV4 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func replaceIPv6(s string) string {
	next := 10
	mapped := map[string]string{}
	return ipv6RE.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") == 5 && !strings.Contains(m, "::") && hextetsAreMAC(m) {
			return m
		}
		addr, err := netip.ParseAddr(m)
		if err != nil || !addr.Is6() {
			return m
		}
		if addr.Is4In6() {
			return m
		}
		if keepV6(addr) {
			return m
		}
		key := addr.String()
		if repl, ok := mapped[key]; ok {
			return repl
		}
		repl := fmt.Sprintf("2001:db8::%d", next)
		if next < 0xffff {
			next++
		}
		mapped[key] = repl
		return repl
	})
}

func hextetsAreMAC(m string) bool {
	parts := strings.Split(m, ":")
	if len(parts) != 6 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 {
			return false
		}
	}
	return true
}

func keepV6(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsUnspecified() || docV6.Contains(addr)
}

func replaceFQDN(s string) string {
	return fqdnRE.ReplaceAllStringFunc(s, func(m string) string {
		if allowedHost(m) {
			return m
		}
		return "host.example"
	})
}

func allowedHost(h string) bool {
	h = strings.ToLower(h)
	switch h {
	case "localhost", "host.example", "example.com", "broadcasthost":
		return true
	}
	for _, suf := range []string{".example.com", ".example", ".invalid", ".test", ".localhost"} {
		if strings.HasSuffix(h, suf) && len(h) > len(suf) {
			return true
		}
	}
	return false
}

func lookSecret(s string) error {
	for _, re := range secretRE {
		if re.FindStringIndex(s) != nil {
			return SecretError{Why: "a secret-looking string remains"}
		}
	}
	return nil
}

func leftoverPrivate(s string) error {
	for _, m := range ipv4RE.FindAllString(s, -1) {
		addr, err := netip.ParseAddr(m)
		if err != nil || keepV4(addr) {
			continue
		}
		if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
			return SecretError{Why: "a private address remains"}
		}
	}
	return nil
}
