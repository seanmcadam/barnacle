// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s SNMP) validate(target string) error {
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("config: %s snmp port %d", target, s.Port)
	}
	switch s.Version {
	case SNMPV2c, SNMPV3:
	default:
		return fmt.Errorf("config: %s snmp version %q", target, s.Version)
	}
	if err := positiveDuration(target+" snmp.timeout", s.Timeout, 100*time.Millisecond, 30*time.Second); err != nil {
		return err
	}
	if s.Retries < 1 || s.Retries > 5 {
		return fmt.Errorf("config: %s snmp retries %d", target, s.Retries)
	}
	if len(s.Interfaces) == 0 {
		return fmt.Errorf("config: %s snmp requires an interface", target)
	}
	switch s.Version {
	case SNMPV2c:
		if err := validCommunity(s.Community); err != nil {
			return err
		}
		if s.User != "" || s.AuthProtocol != "" || s.AuthPass != "" || s.PrivProtocol != "" || s.PrivPass != "" {
			return fmt.Errorf("config: %s snmp v2c does not take v3 fields", target)
		}
	case SNMPV3:
		if err := validToken(target+" snmp.user", s.User, 32); err != nil {
			return err
		}
		if err := validAuth(s.AuthProtocol, s.AuthPass); err != nil {
			return fmt.Errorf("config: %s %w", target, err)
		}
		if err := validPriv(s.PrivProtocol, s.PrivPass, s.AuthProtocol); err != nil {
			return fmt.Errorf("config: %s %w", target, err)
		}
	}
	seen := make(map[string]struct{}, len(s.Interfaces))
	indexes := make(map[int]struct{}, len(s.Interfaces))
	for _, iface := range s.Interfaces {
		if err := validIface(iface.Name); err != nil {
			return err
		}
		if _, ok := seen[iface.Name]; ok {
			return fmt.Errorf("config: %s duplicate interface %q", target, iface.Name)
		}
		seen[iface.Name] = struct{}{}
		if iface.Index < 0 || iface.Index > 2147483647 {
			return fmt.Errorf("config: %s interface %s index %d", target, iface.Name, iface.Index)
		}
		if iface.Index != 0 {
			if _, ok := indexes[iface.Index]; ok {
				return fmt.Errorf("config: %s duplicate ifIndex %d", target, iface.Index)
			}
			indexes[iface.Index] = struct{}{}
		}
		if err := validIfaceLabel(iface.Label, iface.Name); err != nil {
			return err
		}
		if err := validIfaceMetrics(iface.Metrics); err != nil {
			return err
		}
		if err := validBoundedThreshold(iface.Name+" bandwidth", iface.Bandwidth, maxBandwidthRate); err != nil {
			return err
		}
		if err := validBoundedThreshold(iface.Name+" errors", iface.Errors, maxErrorRate); err != nil {
			return err
		}
	}
	return nil
}

func validCommunity(community string) error {
	if community == "" || len(community) > 128 {
		return fmt.Errorf("config: snmp community")
	}
	for _, r := range community {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("config: snmp community")
		}
	}
	return nil
}

func validAuth(protocol, pass string) error {
	switch protocol {
	case "":
		if pass != "" {
			return errors.New("snmp authPass requires authProtocol")
		}
		return nil
	case "MD5", "SHA", "SHA256":
		if len(pass) < 8 || len(pass) > 128 {
			return errors.New("snmp authPass")
		}
		return nil
	default:
		return fmt.Errorf("snmp authProtocol %q", protocol)
	}
}

func validPriv(protocol, pass, auth string) error {
	switch protocol {
	case "":
		if pass != "" {
			return errors.New("snmp privPass requires privProtocol")
		}
		return nil
	case "DES", "AES":
		if auth == "" {
			return errors.New("snmp privacy requires authentication")
		}
		if len(pass) < 8 || len(pass) > 128 {
			return errors.New("snmp privPass")
		}
		return nil
	default:
		return fmt.Errorf("snmp privProtocol %q", protocol)
	}
}

// MaxIfaceName is the longest SNMP or home-graph interface name.
// Standard ifName is DisplayString(255); 64 covers names such as
// TenGigabitEthernet1/0/48 and HundredGigE0/0/0/31.4094.
const MaxIfaceName = 64

// ValidIface reports whether name is allowed as an SNMP interface name
// or a homeGraphs series interface label.
func ValidIface(name string) error {
	return validIface(name)
}

func validIface(name string) error {
	if name == "" || len(name) > MaxIfaceName {
		return fmt.Errorf("config: interface %q", name)
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//") {
		return fmt.Errorf("config: interface %q", name)
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." {
			return fmt.Errorf("config: interface %q", name)
		}
	}
	for _, r := range name {
		if !ifaceRune(r) {
			return fmt.Errorf("config: interface %q", name)
		}
	}
	return nil
}

func ifaceRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '+':
		return true
	default:
		return false
	}
}

// MaxIfaceLabel is the longest optional interface display label.
// IF-MIB ifName and ifDescr are DisplayString (SIZE (0..255)).
const MaxIfaceLabel = 255

func validIfaceLabel(label, name string) error {
	label = strings.TrimSpace(label)
	if label == "" || label == name {
		return nil
	}
	if len(label) > MaxIfaceLabel {
		return fmt.Errorf("config: interface %s label", name)
	}
	for _, r := range label {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return fmt.Errorf("config: interface %s label", name)
		}
	}
	return nil
}

func validIfaceMetrics(metrics []string) error {
	seen := make(map[string]struct{}, len(metrics))
	for _, metric := range metrics {
		switch metric {
		case IfaceIn, IfaceOut:
		default:
			return fmt.Errorf("config: interface metric %q", metric)
		}
		if _, ok := seen[metric]; ok {
			return fmt.Errorf("config: duplicate interface metric %q", metric)
		}
		seen[metric] = struct{}{}
	}
	return nil
}
