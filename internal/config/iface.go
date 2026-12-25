// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// IfaceIdent turns a discovered ifName or ifDescr into a unique config
// interface name. The original name is kept when it already passes
// ValidIface. Otherwise disallowed characters are rewritten, runs of
// '-' are collapsed, and a numeric suffix is added when the result
// collides with a name already in used. Index is used only when the
// sanitized name would otherwise be empty.
func IfaceIdent(raw string, index int, used map[string]struct{}) string {
	name := strings.TrimSpace(raw)
	if ValidIface(name) != nil {
		name = SanitizeIface(name)
	}
	if name == "" {
		if index > 0 {
			name = "if" + strconv.Itoa(index)
		} else {
			name = "iface"
		}
	}
	if len(name) > MaxIfaceName {
		name = clipIface(name, MaxIfaceName)
	}
	if ValidIface(name) != nil {
		name = SanitizeIface(name)
		if name == "" {
			name = "iface"
		}
	}
	if used == nil {
		return name
	}
	base := name
	for n := 2; ; n++ {
		if _, ok := used[name]; !ok {
			used[name] = struct{}{}
			return name
		}
		suffix := "-" + strconv.Itoa(n)
		stem := base
		if keep := MaxIfaceName - len(suffix); len(stem) > keep {
			stem = clipIface(stem, keep)
		}
		if stem == "" {
			stem = "if"
		}
		name = stem + suffix
	}
}

// SanitizeIface rewrites raw into a ValidIface token. Disallowed
// characters become '-', runs of '-' collapse, and path segments that
// would fail ValidIface are replaced. The result may still be empty.
func SanitizeIface(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if ifaceRune(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := b.String()
	for strings.Contains(name, "//") {
		name = strings.ReplaceAll(name, "//", "/")
	}
	name = strings.Trim(name, "/")
	if name == "" {
		return ""
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "." || part == ".." || part == "" {
			parts[i] = "-"
		}
	}
	name = strings.Join(parts, "/")
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	name = strings.Trim(name, "-.")
	if len(name) > MaxIfaceName {
		name = clipIface(name, MaxIfaceName)
	}
	return name
}

// IfaceLabel is the display label for a discovered name. It is empty
// when raw matches the stored identifier. Control characters are
// dropped and the result is clipped to MaxIfaceLabel.
func IfaceLabel(raw, name string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == name {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	label := strings.TrimSpace(b.String())
	if label == "" || label == name {
		return ""
	}
	if len(label) > MaxIfaceLabel {
		label = clipLabel(label, MaxIfaceLabel)
	}
	return label
}

func clipIface(name string, max int) string {
	if max < 1 {
		return "if"
	}
	if len(name) > max {
		name = name[:max]
	}
	name = strings.Trim(name, "/-.")
	for strings.Contains(name, "//") {
		name = strings.ReplaceAll(name, "//", "/")
	}
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	if name == "" {
		return "if"
	}
	return name
}

func clipLabel(label string, max int) string {
	if max < 1 || label == "" {
		return ""
	}
	if len(label) <= max {
		return label
	}
	for max > 0 && !utf8.RuneStart(label[max]) {
		max--
	}
	return strings.TrimSpace(label[:max])
}
