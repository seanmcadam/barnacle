// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package model

import (
	"fmt"
	"net/netip"
)

// CanonicalIP turns an IP literal into the canonical target key.
//
// IPv4 stays dotted decimal. IPv6 uses RFC 5952 compressed lowercase.
// An IPv4-mapped IPv6 address unmaps to IPv4, so ::ffff:192.0.2.1 and
// 192.0.2.1 are the same key. A zone identifier stays on an IPv6 key,
// for example fe80::1%eth0. Zone spelling is kept as given.
//
// A hostname, a CIDR prefix, a host:port, or any other non-literal is
// rejected. Later PRs call this function. Collectors and the store stay
// on the v0.2.0 name labels until those PRs land.
func CanonicalIP(address string) (string, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return "", fmt.Errorf("model: canonical IP %q: %w", address, err)
	}
	return addr.Unmap().String(), nil
}
