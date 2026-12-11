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
// interface wins.
func MatchInterface(devices []Device, candidates []net.IP, resolved map[string][]net.IP, index int) (string, bool) {
	if index < 1 {
		return "", false
	}
	for _, dev := range devices {
		if dev.Name == "" || !sameHost(dev.Address, candidates, resolved) {
			continue
		}
		for _, iface := range dev.Ifaces {
			if iface.Index == index && iface.Name != "" {
				return model.LinkTarget(dev.Name, iface.Name), true
			}
		}
	}
	return "", false
}

func sameHost(address string, candidates []net.IP, resolved map[string][]net.IP) bool {
	if address == "" {
		return false
	}
	if ip := net.ParseIP(address); ip != nil {
		return ipIn(ip, candidates)
	}
	for _, ip := range resolved[address] {
		if ipIn(ip, candidates) {
			return true
		}
	}
	return false
}

func ipIn(ip net.IP, candidates []net.IP) bool {
	for _, c := range candidates {
		if c != nil && c.Equal(ip) {
			return true
		}
	}
	return false
}
