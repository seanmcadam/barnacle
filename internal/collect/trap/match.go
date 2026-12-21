// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package trap

import (
	"net"

	"github.com/seanmcadam/barnacle/internal/model"
)

// Iface is one configured interface. Index 0 is not matched: the poller
// has not resolved it yet.
type Iface struct {
	Name  string
	Index int
}

// Device is one configured target that can own a link trap.
type Device struct {
	Name    string
	Address string
	Ifaces  []Iface
}

// MatchInterface returns the outage target for a trap source and ifIndex.
// candidates are the UDP source and, for v1, the agent address. resolved
// maps a non-literal device address to the IPs it currently has. A literal
// device address is compared directly. The first matching device and
// interface wins. The outage key is the canonical device IP plus the
// interface name.
func MatchInterface(devices []Device, candidates []net.IP, resolved map[string][]net.IP, index int) (string, bool) {
	if index < 1 {
		return "", false
	}
	for _, dev := range devices {
		ip, ok := matchedIP(dev.Address, candidates, resolved)
		if dev.Name == "" || !ok {
			continue
		}
		for _, iface := range dev.Ifaces {
			if iface.Index == index && iface.Name != "" {
				return model.LinkTarget(ip, iface.Name), true
			}
		}
	}
	return "", false
}

func matchedIP(address string, candidates []net.IP, resolved map[string][]net.IP) (string, bool) {
	if address == "" {
		return "", false
	}
	if ip := net.ParseIP(address); ip != nil {
		if !ipIn(ip, candidates) {
			return "", false
		}
		canon, err := model.CanonicalIP(ip.String())
		if err != nil {
			return "", false
		}
		return canon, true
	}
	for _, ip := range resolved[address] {
		if ipIn(ip, candidates) {
			canon, err := model.CanonicalIP(ip.String())
			if err != nil {
				return "", false
			}
			return canon, true
		}
	}
	return "", false
}

func ipIn(ip net.IP, candidates []net.IP) bool {
	for _, c := range candidates {
		if c != nil && c.Equal(ip) {
			return true
		}
	}
	return false
}
