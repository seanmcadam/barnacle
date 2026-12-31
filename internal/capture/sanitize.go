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
	rewritten, err := replaceAddresses(s)
	if err != nil {
		return nil, err
	}
	s = rewritten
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
	var compiled []*regexp.Regexp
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
		compiled = append(compiled, regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(name)+`\b`))
	}
	for _, re := range compiled {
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

func keepV6(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsUnspecified() || docV6.Contains(addr)
}

func replaceFQDN(s string) string {
	idxs := fqdnRE.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, idx := range idxs {
		b.WriteString(s[last:idx[0]])
		m := s[idx[0]:idx[1]]
		// CIM and similar samples use dotted keys such as cpu.load=.
		// Those are field names, not hostnames.
		if allowedHost(m) || (idx[1] < len(s) && s[idx[1]] == '=') {
			b.WriteString(m)
		} else {
			b.WriteString("host.example")
		}
		last = idx[1]
	}
	b.WriteString(s[last:])
	return b.String()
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
	for i := 0; i < len(s); {
		if end, _, addr, ok := scanIPv6At(s, i); ok {
			if privateOrLinkLocal(addr) {
				return SecretError{Why: "a private address remains"}
			}
			i = end
			continue
		}
		if end, _, addr, ok := scanIPv4At(s, i); ok {
			if privateOrLinkLocal(addr) {
				return SecretError{Why: "a private address remains"}
			}
			i = end
			continue
		}
		i++
	}
	return nil
}

func privateOrLinkLocal(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if keepV4(addr) || keepV6(addr) {
		return false
	}
	return addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// replaceAddresses rewrites IPv4 and IPv6, including hex IPv4-mapped IPv6
// and zero-padded dotted quads. Replacements skip documentation addresses
// already present in s and never clamp onto a reused host number.
func replaceAddresses(s string) (string, error) {
	v4 := newV4Alloc(s)
	v6 := newV6Alloc(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if end, raw, addr, ok := scanIPv6At(s, i); ok {
			repl, err := v6.replace(addr, raw)
			if err != nil {
				return "", err
			}
			b.WriteString(repl)
			i = end
			continue
		}
		if end, raw, addr, ok := scanIPv4At(s, i); ok {
			repl, err := v4.replace(addr, raw)
			if err != nil {
				return "", err
			}
			b.WriteString(repl)
			i = end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String(), nil
}

type v4Alloc struct {
	used   map[string]struct{}
	mapped map[string]string
	pool   []string
	next   int
}

func newV4Alloc(s string) *v4Alloc {
	a := &v4Alloc{
		used:   map[string]struct{}{},
		mapped: map[string]string{},
		pool:   docV4Pool(),
	}
	forEachAddr(s, func(addr netip.Addr) {
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		if addr.Is4() && isDocV4(addr) {
			a.used[addr.String()] = struct{}{}
		}
	})
	return a
}

func (a *v4Alloc) replace(addr netip.Addr, raw string) (string, error) {
	if keepV4(addr) {
		return raw, nil
	}
	key := addr.String()
	if repl, ok := a.mapped[key]; ok {
		return repl, nil
	}
	repl, err := a.take()
	if err != nil {
		return "", err
	}
	a.mapped[key] = repl
	return repl, nil
}

func (a *v4Alloc) take() (string, error) {
	for a.next < len(a.pool) {
		cand := a.pool[a.next]
		a.next++
		if _, ok := a.used[cand]; ok {
			continue
		}
		a.used[cand] = struct{}{}
		return cand, nil
	}
	return "", fmt.Errorf("capture: no documentation IPv4 address remains")
}

type v6Alloc struct {
	used   map[string]struct{}
	mapped map[string]string
	next   int
}

func newV6Alloc(s string) *v6Alloc {
	a := &v6Alloc{
		used:   map[string]struct{}{},
		mapped: map[string]string{},
		next:   10,
	}
	forEachAddr(s, func(addr netip.Addr) {
		if addr.Is6() && !addr.Is4In6() && docV6.Contains(addr) {
			a.used[addr.String()] = struct{}{}
		}
	})
	return a
}

func (a *v6Alloc) replace(addr netip.Addr, raw string) (string, error) {
	if addr.Is4In6() {
		embedded := addr.Unmap()
		if keepV4(embedded) {
			return raw, nil
		}
		key := addr.String()
		if repl, ok := a.mapped[key]; ok {
			return repl, nil
		}
		repl, err := a.take()
		if err != nil {
			return "", err
		}
		a.mapped[key] = repl
		return repl, nil
	}
	if keepV6(addr) {
		return raw, nil
	}
	key := addr.String()
	if repl, ok := a.mapped[key]; ok {
		return repl, nil
	}
	repl, err := a.take()
	if err != nil {
		return "", err
	}
	a.mapped[key] = repl
	return repl, nil
}

func (a *v6Alloc) take() (string, error) {
	for n := a.next; n < 1<<20; n++ {
		cand := formatDocV6(n)
		addr, err := netip.ParseAddr(cand)
		if err != nil {
			continue
		}
		key := addr.String()
		a.next = n + 1
		if _, ok := a.used[key]; ok {
			continue
		}
		a.used[key] = struct{}{}
		return cand, nil
	}
	return "", fmt.Errorf("capture: no documentation IPv6 address remains")
}

func formatDocV6(n int) string {
	// Decimal spellings through 9999 stay compatible with earlier goldens
	// such as 2001:db8::10. Larger counters use extra hextets so the
	// replacement remains a valid IPv6 address.
	if n <= 9999 {
		return fmt.Sprintf("2001:db8::%d", n)
	}
	return fmt.Sprintf("2001:db8::%x:%x", (n>>16)&0xffff, n&0xffff)
}

func docV4Pool() []string {
	pool := make([]string, 0, 3*245)
	for _, prefix := range []string{"192.0.2.", "198.51.100.", "203.0.113."} {
		for host := 10; host <= 254; host++ {
			pool = append(pool, fmt.Sprintf("%s%d", prefix, host))
		}
	}
	return pool
}

func isDocV4(addr netip.Addr) bool {
	for _, p := range docV4 {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func forEachAddr(s string, fn func(netip.Addr)) {
	for i := 0; i < len(s); {
		if end, _, addr, ok := scanIPv6At(s, i); ok {
			fn(addr)
			i = end
			continue
		}
		if end, _, addr, ok := scanIPv4At(s, i); ok {
			fn(addr)
			i = end
			continue
		}
		i++
	}
}

func scanIPv4At(s string, i int) (int, string, netip.Addr, bool) {
	if i >= len(s) || s[i] < '0' || s[i] > '9' {
		return 0, "", netip.Addr{}, false
	}
	if i > 0 && isWord(s[i-1]) {
		return 0, "", netip.Addr{}, false
	}
	j := i
	for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == '.') {
		j++
	}
	for end := j; end > i; end-- {
		raw := s[i:end]
		addr, ok := parseIPv4Loose(raw)
		if !ok {
			continue
		}
		if end < len(s) && isWord(s[end]) {
			continue
		}
		return end, raw, addr, true
	}
	return 0, "", netip.Addr{}, false
}

func scanIPv6At(s string, i int) (int, string, netip.Addr, bool) {
	if i >= len(s) {
		return 0, "", netip.Addr{}, false
	}
	c := s[i]
	if c != ':' && !isHex(c) {
		return 0, "", netip.Addr{}, false
	}
	if i > 0 {
		prev := s[i-1]
		if isHex(prev) || prev == ':' || isWord(prev) {
			return 0, "", netip.Addr{}, false
		}
	}
	j := i
	for j < len(s) && (isHex(s[j]) || s[j] == ':' || s[j] == '.') {
		j++
	}
	for end := j; end > i; end-- {
		raw := s[i:end]
		addr, ok := parseIPv6Loose(raw)
		if !ok {
			continue
		}
		if end < len(s) && (isHex(s[end]) || s[end] == ':' || isWord(s[end])) {
			continue
		}
		return end, raw, addr, true
	}
	return 0, "", netip.Addr{}, false
}

func parseIPv4Loose(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return netip.Addr{}, false
		}
		n := 0
		for j := 0; j < len(p); j++ {
			c := p[j]
			if c < '0' || c > '9' {
				return netip.Addr{}, false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFrom4(b), true
}

func parseIPv6Loose(s string) (netip.Addr, bool) {
	if !strings.Contains(s, ":") {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Is6() {
		return addr, true
	}
	dot := strings.LastIndexByte(s, '.')
	if dot < 0 {
		return netip.Addr{}, false
	}
	start := strings.LastIndexByte(s[:dot], ':')
	if start < 0 {
		return netip.Addr{}, false
	}
	v4, ok := parseIPv4Loose(s[start+1:])
	if !ok {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s[:start+1] + v4.String())
	if err != nil || !addr.Is6() {
		return netip.Addr{}, false
	}
	return addr, true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isWord(c byte) bool {
	return isHex(c) || (c >= 'g' && c <= 'z') || (c >= 'G' && c <= 'Z') || c == '_'
}
