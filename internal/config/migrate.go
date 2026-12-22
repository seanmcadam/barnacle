// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/seanmcadam/barnacle/internal/model"
)

// legacyConfig is the on-disk document plus the v0.2.0 top-level checks
// array. Nested target checks decode through Config. The extra Checks
// field catches only the top-level array. A current file has no top-level
// checks, so that field stays empty.
type legacyConfig struct {
	Config
	Checks []Check `json:"checks"`
}

type legacyBundle struct {
	legacyConfig
	Keys *Envelope `json:"keys,omitempty"`
}

func decodeConfig(data []byte) (Config, error) {
	var doc legacyConfig
	if err := decodeObject(data, &doc); err != nil {
		return Config{}, err
	}
	cfg := doc.Config
	if err := foldLegacyChecks(&cfg, doc.Checks); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func decodeBundle(data []byte) (Bundle, error) {
	var doc legacyBundle
	if err := decodeObject(data, &doc); err != nil {
		return Bundle{}, err
	}
	cfg := doc.Config
	if err := foldLegacyChecks(&cfg, doc.Checks); err != nil {
		return Bundle{}, err
	}
	return Bundle{Config: cfg, Keys: doc.Keys}, nil
}

// foldLegacyChecks moves a v0.2.0 top-level checks array onto the target
// with the same literal address. An IP is matched in canonical form,
// including IPv4-mapped IPv6. A hostname is matched as text, without a
// DNS lookup. A check with no target becomes its own entry and is not
// pinged. Two targets that share the address are an error: the check
// cannot be attached to both without dropping one of them.
func foldLegacyChecks(cfg *Config, legacy []Check) error {
	if len(legacy) == 0 {
		return nil
	}
	index := map[string][]int{}
	for i, target := range cfg.Targets {
		key := unitKey(target.Address)
		if key == "" {
			continue
		}
		index[key] = append(index[key], i)
	}
	for _, check := range legacy {
		host := checkHost(check)
		key := unitKey(host)
		if key == "" {
			return fmt.Errorf("config: check %q has no address to attach", check.Name)
		}
		hits := index[key]
		switch len(hits) {
		case 0:
			addr := canonicalAddress(host)
			cfg.Targets = append(cfg.Targets, Target{
				Address: addr,
				Ping:    flag(false),
				Checks:  []Check{check},
			})
			index[key] = []int{len(cfg.Targets) - 1}
		case 1:
			cfg.Targets[hits[0]].Checks = append(cfg.Targets[hits[0]].Checks, check)
		default:
			a := cfg.Targets[hits[0]].ScheduleName()
			b := cfg.Targets[hits[1]].ScheduleName()
			return fmt.Errorf("config: check %q matches both %q and %q", check.Name, a, b)
		}
	}
	return nil
}

// SetCheck inserts or replaces check on the unit with the same literal
// address. An existing check keeps its place when the address does not
// change. A different address moves it. A new address grows a unit that
// is not pinged. SetCheck does not validate.
func (c *Config) SetCheck(check Check) {
	key := unitKey(checkHost(check))
	placed := false
	for i := range c.Targets {
		for j := 0; j < len(c.Targets[i].Checks); j++ {
			if c.Targets[i].Checks[j].Name != check.Name {
				continue
			}
			if unitKey(c.Targets[i].Address) == key {
				c.Targets[i].Checks[j] = check
				placed = true
				break
			}
			c.Targets[i].Checks = append(c.Targets[i].Checks[:j], c.Targets[i].Checks[j+1:]...)
			break
		}
	}
	if placed {
		c.dropIdleTargets()
		return
	}
	for i := range c.Targets {
		if unitKey(c.Targets[i].Address) == key && key != "" {
			c.Targets[i].Checks = append(c.Targets[i].Checks, check)
			c.dropIdleTargets()
			return
		}
	}
	c.Targets = append(c.Targets, Target{
		Address: canonicalAddress(checkHost(check)),
		Ping:    flag(false),
		Checks:  []Check{check},
	})
	c.dropIdleTargets()
}

// RemoveCheck deletes the check with this name.
// A unit that is not pinged and has nothing else to collect is removed
// with it. Ping, SNMP, and SSH on the unit stay.
func (c *Config) RemoveCheck(name string) {
	for i := range c.Targets {
		if len(c.Targets[i].Checks) == 0 {
			continue
		}
		next := make([]Check, 0, len(c.Targets[i].Checks))
		for _, check := range c.Targets[i].Checks {
			if check.Name != name {
				next = append(next, check)
			}
		}
		if len(next) == 0 {
			next = nil
		}
		c.Targets[i].Checks = next
	}
	c.dropIdleTargets()
}

// dropIdleTargets removes units that would not collect anything.
// A ping target stays, even with no checks. The slice is replaced so a
// filter cannot alias a caller's backing array.
func (c *Config) dropIdleTargets() {
	next := make([]Target, 0, len(c.Targets))
	for _, target := range c.Targets {
		if !target.Pinged() && target.SNMP == nil && target.SSH == nil && len(target.Checks) == 0 {
			continue
		}
		next = append(next, target)
	}
	c.Targets = next
}

// unitKey groups an address without a DNS lookup.
// Literal IPs use the canonical form, so ::ffff:192.0.2.1 and 192.0.2.1
// are one unit. Hostnames are trimmed and compared case-insensitively.
func unitKey(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if ip, ok := canonicalLiteral(address); ok {
		return "ip:" + ip
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip, ok := canonicalLiteral(host); ok {
		return "ip:" + ip
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return ""
	}
	return "host:" + strings.ToLower(host)
}

// canonicalAddress is the address stored on a new unit.
// An IP literal is canonical. A hostname is the host without a port,
// still unresolved.
func canonicalAddress(address string) string {
	address = strings.TrimSpace(address)
	if ip, ok := canonicalLiteral(address); ok {
		return ip
	}
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip, ok := canonicalLiteral(host); ok {
		return ip
	}
	return strings.TrimSuffix(host, ".")
}

func canonicalLiteral(address string) (string, bool) {
	ip, err := model.CanonicalIP(strings.TrimSpace(address))
	if err != nil {
		return "", false
	}
	return ip, true
}

// legacyChecksField reports whether data is a JSON object with a top-level
// checks member. Tests use it to show that a save dropped the old shape.
func legacyChecksField(data []byte) bool {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return false
	}
	_, ok := doc["checks"]
	return ok
}
