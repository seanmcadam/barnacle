// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"fmt"
	"strings"

	"github.com/seanmcadam/barnacle/internal/model"
)

// Parents maps a target name to the name of the upstream target named by
// DependsOn. A target with no parent is absent. Canonical IPs match, so
// a mapped or fully spelled parent finds the upstream address. Call it
// on a prepared config. An unknown parent or a cycle is rejected by
// validation and is not given a scheduler edge here when the parent IP
// matches nothing. A disabled parent is not a scheduler edge: the walk
// continues to that parent's own upstream, so a child is not held
// because a disabled device is missing from the collector set.
func (c Config) Parents() map[string]string {
	byIP, dup := c.targetIPs()
	byName := make(map[string]Target, len(c.Targets))
	for _, target := range c.Targets {
		byName[target.ScheduleName()] = target
	}
	out := make(map[string]string)
	for _, target := range c.Targets {
		ip, ok := canonicalParent(target.DependsOn)
		if !ok || ip == "" {
			continue
		}
		if _, bad := dup[ip]; bad {
			continue
		}
		parent, found := byIP[ip]
		if !found || parent == "" {
			continue
		}
		parent = enabledAncestor(parent, byName, byIP, dup)
		if parent == "" {
			continue
		}
		out[target.ScheduleName()] = parent
	}
	return out
}

// enabledAncestor walks from name through disabled parents. The first
// enabled ancestor is returned. An empty result means every ancestor on
// that walk is disabled or missing.
func enabledAncestor(name string, byName map[string]Target, byIP map[string]string, dup map[string]struct{}) string {
	seen := map[string]struct{}{}
	for name != "" {
		if _, loop := seen[name]; loop {
			return ""
		}
		seen[name] = struct{}{}
		target, ok := byName[name]
		if !ok {
			return name
		}
		if !target.Disabled {
			return name
		}
		ip, ok := canonicalParent(target.DependsOn)
		if !ok || ip == "" {
			return ""
		}
		if _, bad := dup[ip]; bad {
			return ""
		}
		next, found := byIP[ip]
		if !found {
			return ""
		}
		name = next
	}
	return ""
}

// canonicalParent trims a dependsOn value. An empty value is no parent.
// A valid IP is returned in canonical form. ok is false when the text
// is not an IP, and the caller keeps it so validation can name it.
func canonicalParent(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	ip, err := model.CanonicalIP(raw)
	if err != nil {
		return raw, false
	}
	return ip, true
}

// targetIPs maps a canonical address to the target that uses it.
// Hostnames are omitted. dup holds addresses used by more than one target.
func (c Config) targetIPs() (map[string]string, map[string]struct{}) {
	byIP := make(map[string]string, len(c.Targets))
	dup := map[string]struct{}{}
	for _, target := range c.Targets {
		if !target.Pinged() {
			continue
		}
		ip, err := model.CanonicalIP(target.Address)
		if err != nil {
			continue
		}
		if prev, ok := byIP[ip]; ok && prev != target.ScheduleName() {
			dup[ip] = struct{}{}
			continue
		}
		byIP[ip] = target.ScheduleName()
	}
	return byIP, dup
}

// validateDependsOn checks the device-to-device graph.
// A parent is one canonical IP of another target. A target may name
// one upstream, not a list. A cycle, including a target that depends
// on itself, is rejected. The scheduler then skips a target while any
// ancestor is down, and checks it again when that ancestor is up.
func (c Config) validateDependsOn() error {
	byIP, dup := c.targetIPs()
	parentOf := make(map[string]string)
	for _, target := range c.Targets {
		raw := strings.TrimSpace(target.DependsOn)
		if raw == "" {
			continue
		}
		ip, err := model.CanonicalIP(raw)
		if err != nil {
			return fmt.Errorf("config: target %s dependsOn %q is not an IP", target.ScheduleName(), raw)
		}
		if _, bad := dup[ip]; bad {
			return fmt.Errorf("config: target %s dependsOn %q matches more than one target", target.ScheduleName(), ip)
		}
		parent, ok := byIP[ip]
		if !ok {
			return fmt.Errorf("config: target %s dependsOn %q is not a configured target", target.ScheduleName(), ip)
		}
		parentOf[target.ScheduleName()] = parent
	}
	for start := range parentOf {
		seen := map[string]struct{}{}
		var path []string
		cur := start
		for {
			if _, ok := seen[cur]; ok {
				return fmt.Errorf("config: dependsOn cycle: %s", strings.Join(append(path, cur), " -> "))
			}
			seen[cur] = struct{}{}
			path = append(path, cur)
			next, ok := parentOf[cur]
			if !ok {
				break
			}
			cur = next
		}
	}
	return nil
}
