// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	maxHostBytes   = 253
	maxLabelBytes  = 63
	minListenPort  = 1
	maxListenPort  = 65535
	maxListenBytes = 256
)

// ValidHost reports whether host is a literal IP or an RFC 1123 hostname.
// Invalid IP-shaped strings such as 999.1.1.1, 1.2.3, and ::gggg are rejected
// even though a hostname is otherwise allowed.
func ValidHost(host string) error {
	return validHost(host)
}

// ValidTargetName reports whether name is allowed as a target, check,
// Starlink, or rule name.
func ValidTargetName(name string) error {
	return validTargetName(name)
}

// ValidSSHUser reports whether user is allowed as an SSH login name.
func ValidSSHUser(user string) error {
	return validSSHUser(user)
}

func validHost(host string) error {
	if host == "" || len(host) > maxHostBytes || strings.ContainsFunc(host, unicode.IsSpace) {
		return fmt.Errorf("host %q", host)
	}
	if strings.Contains(host, "/") {
		return fmt.Errorf("host %q", host)
	}
	if _, err := model.CanonicalIP(host); err == nil {
		return nil
	}
	if ipShaped(host) {
		return fmt.Errorf("host %q", host)
	}
	return validHostname(host)
}

func validHostname(host string) error {
	if host == "" || len(host) > maxHostBytes || strings.HasPrefix(host, "-") {
		return fmt.Errorf("host %q", host)
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return fmt.Errorf("host %q", host)
	}
	labels := strings.Split(trimmed, ".")
	numeric := true
	for _, label := range labels {
		if err := validHostLabel(label); err != nil {
			return fmt.Errorf("host %q", host)
		}
		if !allDigits(label) {
			numeric = false
		}
	}
	if numeric && len(labels) > 1 {
		return fmt.Errorf("host %q", host)
	}
	if allDigits(labels[len(labels)-1]) {
		return fmt.Errorf("host %q", host)
	}
	return nil
}

func validHostLabel(label string) error {
	if label == "" || len(label) > maxLabelBytes {
		return fmt.Errorf("label %q", label)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return fmt.Errorf("label %q", label)
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return fmt.Errorf("label %q", label)
		}
	}
	return nil
}

func ipShaped(host string) bool {
	if strings.Contains(host, ":") || strings.Contains(host, "%") {
		return true
	}
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || !allDigits(label) {
			return false
		}
	}
	return strings.Contains(host, ".")
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validPortNumber(n int) error {
	if n < minListenPort || n > maxListenPort {
		return fmt.Errorf("port %d", n)
	}
	return nil
}

func validPortText(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("port %q", port)
	}
	return validPortNumber(n)
}

func validHostPort(addr string, allowEmptyHost bool) error {
	if addr == "" || len(addr) > maxListenBytes || strings.ContainsFunc(addr, unicode.IsSpace) {
		return fmt.Errorf("address %q", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("address %q", addr)
	}
	if err := validPortText(port); err != nil {
		return fmt.Errorf("address %q", addr)
	}
	if host == "" {
		if allowEmptyHost {
			return nil
		}
		return fmt.Errorf("address %q", addr)
	}
	if err := validHost(host); err != nil {
		return fmt.Errorf("address %q", addr)
	}
	return nil
}

func validListen(addr string) error {
	if err := validHostPort(addr, true); err != nil {
		return fmt.Errorf("config: listen %q", addr)
	}
	return nil
}

func validServer(server string) error {
	if server == "" || len(server) > maxHostBytes || strings.ContainsFunc(server, unicode.IsSpace) {
		return fmt.Errorf("server %q", server)
	}
	if host, port, err := net.SplitHostPort(server); err == nil {
		if host == "" {
			return fmt.Errorf("server %q", server)
		}
		if err := validPortText(port); err != nil {
			return fmt.Errorf("server %q", server)
		}
		if err := validHost(host); err != nil {
			return fmt.Errorf("server %q", server)
		}
		return nil
	}
	if err := validHost(server); err != nil {
		return fmt.Errorf("server %q", server)
	}
	return nil
}

func validURLHost(u *url.URL) error {
	if u == nil {
		return fmt.Errorf("url host")
	}
	if err := validHost(u.Hostname()); err != nil {
		return err
	}
	if port := u.Port(); port != "" {
		return validPortText(port)
	}
	return nil
}

func validFromToken(part string) error {
	if part == "" || len(part) > 128 {
		return fmt.Errorf("from token %q", part)
	}
	if strings.Contains(part, "/") {
		if _, _, err := net.ParseCIDR(part); err != nil {
			return fmt.Errorf("from token %q", part)
		}
		return nil
	}
	if _, err := model.CanonicalIP(part); err == nil {
		return nil
	}
	if ipShaped(part) {
		return fmt.Errorf("from token %q", part)
	}
	for _, r := range part {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == ':' || r == '*' || r == '?' || r == '-' || r == '_':
		default:
			return fmt.Errorf("from token %q", part)
		}
	}
	return nil
}
