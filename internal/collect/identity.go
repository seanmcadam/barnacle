// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"context"
	"fmt"
	"net"
	"net/url"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/netutil"
)

// HostIdentity is the canonical IP of the local host collector.
// Host stats have no configured address, so the loopback key is the
// store identity. The display name stays "host".
const HostIdentity = "127.0.0.1"

// LookupIP looks up a hostname. Tests pass a fake. A nil lookup uses
// the host resolver.
type LookupIP func(ctx context.Context, network, host string) ([]net.IP, error)

// LiteralIdentity returns the canonical IP when address is an IP
// literal, including host:port and a bracketed IPv6 address. A hostname
// returns empty.
func LiteralIdentity(address string) string {
	return netutil.Literal(address)
}

// ResolveIdentity turns address into the canonical target key.
// An IP literal is canonicalized and is not looked up. A hostname is
// resolved and the first IPv4 address is preferred, matching the ping
// collector. lookup nil uses the host resolver.
func ResolveIdentity(ctx context.Context, address string, lookup LookupIP) (string, error) {
	if ip := LiteralIdentity(address); ip != "" {
		return ip, nil
	}
	host := netutil.Host(address)
	if host == "" {
		return "", fmt.Errorf("collect: identity %q", address)
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIP
	}
	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("collect: resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("collect: resolve %s: no addresses", host)
	}
	chosen := ips[0]
	for _, candidate := range ips {
		if candidate.To4() != nil {
			chosen = candidate
			break
		}
	}
	ip, err := model.CanonicalIP(chosen.String())
	if err != nil {
		return "", err
	}
	return ip, nil
}

// URLIdentity returns the host of an HTTP URL for ResolveIdentity.
func URLIdentity(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// SampleTarget is the series target label. After a successful lookup it
// is the canonical IP. Until then it is the configured name, matching
// StoreKey's fallback, so a resolve failure does not write target="".
func SampleTarget(identity, name string) string {
	if identity != "" {
		return identity
	}
	return name
}

// StoreKey is the outage and alert identity of c. An empty Identity
// falls back to Name so a test collector can keep a non-IP key.
// A DNS or HTTP collector may also implement StoreKey() so two checks
// on one IP keep separate outages and alerts.
func StoreKey(c Collector) string {
	if c == nil {
		return ""
	}
	if keyed, ok := c.(interface{ StoreKey() string }); ok {
		if key := keyed.StoreKey(); key != "" {
			return key
		}
	}
	if id := c.Identity(); id != "" {
		return id
	}
	return c.Name()
}
