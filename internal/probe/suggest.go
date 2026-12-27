// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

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
		ident := config.IfaceIdent(name, index, used)
		snmp.Interfaces = append(snmp.Interfaces, config.Interface{
			Name: ident, Label: config.IfaceLabel(name, ident), Index: index,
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
func sshLogin(ctx context.Context, opt Options, device string) (user string, port int, keyID string) {
	user = "barnacle"
	port = config.DefaultSSHPort
	keyID = opt.KeyID
	var named, addressed *config.SSH
	for i := range opt.Config.Targets {
		target := opt.Config.Targets[i]
		if target.SSH == nil {
			continue
		}
		if addressed == nil && hostMatchesTarget(ctx, opt.Host, target) {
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
