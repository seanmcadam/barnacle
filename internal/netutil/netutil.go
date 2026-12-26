// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package netutil is host and IP identity helpers.
//
// Canonical IP form stays in model.CanonicalIP. This package strips
// host:port and brackets, then asks that function for the key.
package netutil

import (
	"net"
	"strings"

	"github.com/seanmcadam/barnacle/internal/model"
)

// Host returns the host part of address.
// Whitespace is trimmed. A host:port is split. IPv6 brackets are removed.
// An empty address returns empty.
func Host(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return strings.Trim(address, "[]")
}

// HostKeepPortHost returns the host of address the way config migration
// does: a split is used only when the host part is non-empty, then
// brackets are trimmed.
func HostKeepPortHost(address string) string {
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil && h != "" {
		host = h
	}
	return strings.Trim(host, "[]")
}

// HostFromAddr returns the host of a network address. A nil address
// returns empty. When the address has no port, the address string is
// returned unchanged.
func HostFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

// CloneAddr copies a UDP address so a later ReadFrom cannot overwrite
// the IP stored with a queued datagram. Other address types are returned
// unchanged.
func CloneAddr(addr net.Addr) net.Addr {
	if addr == nil {
		return nil
	}
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return addr
	}
	ip := make(net.IP, len(udp.IP))
	copy(ip, udp.IP)
	return &net.UDPAddr{IP: ip, Port: udp.Port, Zone: udp.Zone}
}

// IPFromAddr returns the IP of a network address. A UDP address uses
// its IP field. Any other address is parsed from the host part.
func IPFromAddr(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	if u, ok := addr.(*net.UDPAddr); ok {
		return u.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return net.ParseIP(addr.String())
	}
	return net.ParseIP(host)
}

// Canonical trims space and canonicalizes an IP literal.
func Canonical(address string) (string, error) {
	return model.CanonicalIP(strings.TrimSpace(address))
}

// CanonicalOK is Canonical with a boolean instead of an error.
func CanonicalOK(address string) (string, bool) {
	ip, err := Canonical(address)
	if err != nil {
		return "", false
	}
	return ip, true
}

// CanonicalOrKeep canonicalizes an IP literal. Any other string is
// returned unchanged.
func CanonicalOrKeep(value string) string {
	if ip, err := model.CanonicalIP(value); err == nil {
		return ip
	}
	return value
}

// Literal returns the canonical IP when address is an IP literal,
// including host:port and a bracketed IPv6 address. A hostname returns
// empty.
func Literal(address string) string {
	host := Host(address)
	if host == "" {
		return ""
	}
	ip, err := model.CanonicalIP(host)
	if err != nil {
		return ""
	}
	return ip
}

// IsIP reports whether host is an IP literal.
func IsIP(host string) bool {
	return net.ParseIP(host) != nil
}

// Family returns "-4" or "-6" for an IP literal. A hostname returns
// false. An IPv4-mapped IPv6 address is IPv4.
func Family(address string) (string, bool) {
	ip := net.ParseIP(address)
	if ip == nil {
		return "", false
	}
	if ip.To4() == nil {
		return "-6", true
	}
	return "-4", true
}

// FamilyFromIPs prefers IPv4 when any address is IPv4. An IPv6-only
// list returns "-6". An empty list returns false.
func FamilyFromIPs(ips []net.IP) (string, bool) {
	has6 := false
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			return "-4", true
		}
		if ip.To16() != nil {
			has6 = true
		}
	}
	if has6 {
		return "-6", true
	}
	return "", false
}
