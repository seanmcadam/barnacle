// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

// ifaceIdent turns an SNMP ifName or ifDescr into a config interface
// name, unique within used. The original name is kept when it already
// passes config.ValidIface. Otherwise only disallowed characters are
// rewritten. Index is used only when the sanitized name would otherwise
// be empty.
func ifaceIdent(raw string, index int, used map[string]struct{}) string {
	name := strings.TrimSpace(raw)
	if config.ValidIface(name) != nil {
		name = sanitizeIface(name)
	}
	if name == "" {
		if index > 0 {
			name = "if" + strconv.Itoa(index)
		} else {
			name = "iface"
		}
	}
	if len(name) > config.MaxIfaceName {
		name = clipIface(name, config.MaxIfaceName)
	}
	if config.ValidIface(name) != nil {
		name = sanitizeIface(name)
		if name == "" {
			name = "iface"
		}
	}
	base := name
	for n := 2; ; n++ {
		if _, ok := used[name]; !ok {
			used[name] = struct{}{}
			return name
		}
		suffix := "-" + strconv.Itoa(n)
		stem := base
		if keep := config.MaxIfaceName - len(suffix); len(stem) > keep {
			stem = clipIface(stem, keep)
		}
		if stem == "" {
			stem = "if"
		}
		name = stem + suffix
	}
}

func sanitizeIface(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if ifaceKeep(r) {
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
	name = strings.Trim(name, "-.")
	if len(name) > config.MaxIfaceName {
		name = clipIface(name, config.MaxIfaceName)
	}
	return name
}

func ifaceKeep(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '+':
		return true
	default:
		return false
	}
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
	if name == "" {
		return "if"
	}
	return name
}

func pingSuggestion(device, host string) Suggestion {
	return Suggestion{
		ID:     "ping",
		Kind:   "ping",
		Title:  "Ping " + host,
		Detail: "fping reachability",
		Device: device,
		Threshold: &ThresholdOffer{
			ID:    "ping-threshold",
			Label: "starting latency and loss thresholds",
		},
		Target: config.Target{Name: device, Address: host},
	}
}

func snmpSuggestion(device, host string, facts SNMPFacts) Suggestion {
	ifaces := facts.Interfaces
	indexes := facts.Indexes
	if len(ifaces) == 0 {
		ifaces = []string{"eth0"}
		indexes = nil
	}
	if len(ifaces) > 8 {
		ifaces = ifaces[:8]
		if len(indexes) > 8 {
			indexes = indexes[:8]
		}
	}
	snmp := &config.SNMP{
		Port:         facts.Port,
		Version:      facts.Version,
		Community:    facts.Community,
		User:         facts.User,
		AuthProtocol: facts.AuthProtocol,
		AuthPass:     facts.AuthPass,
		PrivProtocol: facts.PrivProtocol,
		PrivPass:     facts.PrivPass,
	}
	used := map[string]struct{}{}
	for i, name := range ifaces {
		index := 0
		if i < len(indexes) {
			index = indexes[i]
		}
		snmp.Interfaces = append(snmp.Interfaces, config.Interface{
			Name: ifaceIdent(name, index, used), Index: index,
		})
	}
	if snmp.Version == "" {
		snmp.Version = config.SNMPV2c
	}
	if snmp.Port == 0 {
		snmp.Port = config.DefaultSNMPPort
	}
	if snmp.Version == config.SNMPV2c && snmp.Community == "" {
		snmp.Community = "public"
	}
	detail := facts.SysDescr
	if detail == "" {
		detail = fmt.Sprintf("UDP %d", snmp.Port)
	}
	return Suggestion{
		ID:     "snmp",
		Kind:   "snmp",
		Title:  "SNMP " + host,
		Detail: detail,
		Device: device,
		Threshold: &ThresholdOffer{
			ID:    "snmp-threshold",
			Label: "starting bandwidth threshold",
		},
		Target: config.Target{Name: device, Address: host, SNMP: snmp},
	}
}

// sshLogin is the login the probe should try. A target whose address is
// the scanned host keeps its saved user, port, and key. A reverse-DNS
// name match is the fallback. A new host uses the barnacle account on
// port 22 and the key the caller supplied.
func sshLogin(opt Options, device string) (user string, port int, keyID string) {
	user = "barnacle"
	port = config.DefaultSSHPort
	keyID = opt.KeyID
	var named, addressed *config.SSH
	for i := range opt.Config.Targets {
		target := opt.Config.Targets[i]
		if target.SSH == nil {
			continue
		}
		if addressed == nil && hostMatchesTarget(opt.Host, target) {
			addressed = target.SSH
		}
		if named == nil && target.Name == device {
			named = target.SSH
		}
	}
	ssh := addressed
	if ssh == nil {
		ssh = named
	}
	if ssh == nil {
		return user, port, keyID
	}
	if ssh.User != "" {
		user = ssh.User
	}
	if ssh.Port != 0 {
		port = ssh.Port
	}
	if ssh.KeyID != "" {
		keyID = ssh.KeyID
	}
	return user, port, keyID
}

func sshSuggestion(device, host, banner, user string, port int, keyID string) Suggestion {
	profile := config.ProfileLinux
	low := strings.ToLower(banner)
	switch {
	case strings.Contains(low, "windows"):
		profile = config.ProfileWindows
	case strings.Contains(low, "darwin"):
		profile = config.ProfileMacOS
	}
	if port == 0 {
		port = config.DefaultSSHPort
	}
	return Suggestion{
		ID:     "ssh",
		Kind:   "ssh",
		Title:  "SSH " + host,
		Detail: strings.TrimSpace(banner),
		Device: device,
		Target: config.Target{
			Name: device, Address: host,
			SSH: &config.SSH{
				User: user, Port: port, KeyID: keyID, Profile: profile,
			},
		},
	}
}

// httpURL builds an HTTP or HTTPS URL. IPv6 literals are bracketed so
// url.Parse and validateHTTP accept them. Default ports are left off.
func httpURL(scheme, host string, port int, path string) string {
	authority := bracketHost(host)
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		authority = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	}
	return scheme + "://" + authority + path
}

func bracketHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func httpSuggestion(device, name, rawURL string, facts HTTPFacts) Suggestion {
	check := config.Check{
		Name:    device + "-" + name,
		Kind:    config.KindHTTP,
		URL:     rawURL,
		Display: config.DisplayStatus,
	}
	// Probe records certificate facts over a skip-verify fetch, but the
	// saved check verifies TLS unless the operator turns skipVerify on.
	sug := Suggestion{
		ID:     "http-" + name,
		Kind:   "http",
		Title:  rawURL,
		Detail: fmt.Sprintf("status %d", facts.Status),
		Device: device,
		Check:  &check,
		Threshold: &ThresholdOffer{
			ID:    "http-" + name + "-threshold",
			Label: "starting response-time threshold",
		},
	}
	if facts.CertOK {
		sug.Detail = fmt.Sprintf("status %d, certificate %.0f days", facts.Status, facts.CertDays)
	}
	return sug
}

func dnsSuggestion(device, host string) Suggestion {
	return Suggestion{
		ID:     "dns",
		Kind:   "dns",
		Title:  "DNS " + host,
		Detail: "resolver check for example.com",
		Device: device,
		Check: &config.Check{
			Name: device + "-dns", Kind: config.KindDNS, Server: host,
			Query: "example.com", Display: config.DisplayStatus,
		},
	}
}

func starlinkSuggestion() Suggestion {
	return Suggestion{
		ID:       "starlink",
		Kind:     "starlink",
		Title:    "Starlink device present",
		Detail:   StarlinkAddr,
		Device:   "starlink",
		Starlink: true,
		Target:   config.Target{Name: "starlink", Address: "192.168.100.1"},
	}
}
