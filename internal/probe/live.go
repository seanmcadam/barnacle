// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
)

const dialBudget = 500 * time.Millisecond

// Live dials the network. A zero Live is ready to use.
type Live struct {
	Pinger ping.Pinger
	Dialer snmp.Dialer
}

var _ Transport = Live{}

var titlePattern = regexp.MustCompile(`(?i)<title[^>]*>\s*([^<]{1,120})`)

// Ping runs one short fping burst.
func (l Live) Ping(ctx context.Context, host string) (parse.Burst, error) {
	p := l.Pinger
	if p == nil {
		p = ping.Exec{}
	}
	out, err := p.Ping(ctx, ping.Spec{Address: host, Count: 1, Period: 50 * time.Millisecond, Timeout: dialBudget})
	if err != nil {
		return parse.Burst{}, err
	}
	bursts, err := parse.ParseFping(out)
	if err != nil {
		return parse.Burst{}, err
	}
	for _, burst := range bursts {
		if burst.Target == host || burst.Target == "" || len(bursts) == 1 {
			return burst, nil
		}
	}
	return parse.Burst{}, nil
}

// Reverse looks up the PTR name. A hostname is returned unchanged.
func (Live) Reverse(ctx context.Context, host string) (string, error) {
	if net.ParseIP(host) == nil {
		return host, nil
	}
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, host)
	if err != nil || len(names) == 0 {
		return "", err
	}
	return strings.TrimSuffix(names[0], "."), nil
}

// TCPOpen reports whether a TCP connect succeeded.
func (Live) TCPOpen(ctx context.Context, host string, port int) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, nil
	}
	_ = conn.Close()
	return true, nil
}

// UDPOpen reports whether SNMP or DNS answered. Other UDP ports are
// closed unless a datagram gets a reply, so a timeout is not treated as open.
func (l Live) UDPOpen(ctx context.Context, host string, port int) (bool, error) {
	switch port {
	case 161:
		_, err := l.SNMP(ctx, host, port, config.Config{})
		return err == nil, nil
	case 53:
		ok, err := l.DNS(ctx, host)
		if err != nil {
			return false, nil
		}
		return ok, nil
	default:
		return udpReply(ctx, host, port), nil
	}
}

// SNMP reads sysDescr, sysObjectID, sysName, ifName, and hrSystemUptime.
// v2c communities already in the config are tried before v3 users. An
// empty config tries the community public.
func (l Live) SNMP(ctx context.Context, host string, port int, cfg config.Config) (SNMPFacts, error) {
	dialer := l.Dialer
	if dialer == nil {
		dialer = snmp.GoSNMP{}
	}
	var last error
	for _, cred := range snmpCreds(cfg) {
		facts, err := snmpOne(ctx, dialer, host, port, cred)
		if err != nil {
			last = err
			continue
		}
		return facts, nil
	}
	if last == nil {
		last = errSNMP
	}
	return SNMPFacts{}, last
}

// Banner reads the SSH identification line.
func (Live) Banner(ctx context.Context, host string, port int) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	buf := make([]byte, 255)
	n, err := conn.Read(buf)
	if n == 0 && err != nil {
		return "", err
	}
	line := string(buf[:n])
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line), nil
}

// HTTP fetches a URL without following redirects. TLS verification is
// skipped so a self-signed device still reports its certificate.
func (Live) HTTP(ctx context.Context, rawURL string) (HTTPFacts, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return HTTPFacts{}, err
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	res, err := client.Do(req)
	if err != nil {
		return HTTPFacts{Err: err.Error()}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	facts := HTTPFacts{Status: res.StatusCode, Server: res.Header.Get("Server")}
	if m := titlePattern.FindSubmatch(body); len(m) == 2 {
		facts.Title = strings.TrimSpace(string(m[1]))
	}
	if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 {
		leaf := res.TLS.PeerCertificates[0]
		facts.CertDays = time.Until(leaf.NotAfter).Hours() / 24
		facts.CertOK = true
	}
	return facts, nil
}

// DNS asks server for example.com. An NXDOMAIN still counts as an answer.
func (Live) DNS(ctx context.Context, server string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
	_, err := resolver.LookupHost(ctx, "example.com")
	if err == nil {
		return true, nil
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return true, nil
	}
	return false, err
}

// Starlink dials the dish with a short budget so a missing dish does not
// use the whole probe timeout.
func (Live) Starlink(ctx context.Context, addr string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	return DialStarlink(ctx, addr)
}

type snmpCred struct {
	version      string
	community    string
	user         string
	authProtocol string
	authPass     string
	privProtocol string
	privPass     string
}

func snmpCreds(cfg config.Config) []snmpCred {
	var out []snmpCred
	seen := map[string]bool{}
	add := func(cred snmpCred) {
		key := cred.version + "\x00" + cred.community + "\x00" + cred.user
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, cred)
	}
	for _, target := range cfg.Targets {
		if target.SNMP == nil {
			continue
		}
		add(credFrom(target.SNMP))
	}
	if cfg.Traps.User != "" {
		add(snmpCred{
			version: config.SNMPV3, user: cfg.Traps.User,
			authProtocol: cfg.Traps.AuthProtocol, authPass: cfg.Traps.AuthPass,
			privProtocol: cfg.Traps.PrivProtocol, privPass: cfg.Traps.PrivPass,
		})
	} else if cfg.Traps.Community != "" {
		add(snmpCred{version: config.SNMPV2c, community: cfg.Traps.Community})
	}
	if len(out) == 0 {
		add(snmpCred{version: config.SNMPV2c, community: "public"})
	}
	return out
}

func credFrom(s *config.SNMP) snmpCred {
	version := s.Version
	if version == "" {
		version = config.SNMPV2c
	}
	return snmpCred{
		version: version, community: s.Community, user: s.User,
		authProtocol: s.AuthProtocol, authPass: s.AuthPass,
		privProtocol: s.PrivProtocol, privPass: s.PrivPass,
	}
}

func snmpOne(ctx context.Context, dialer snmp.Dialer, host string, port int, cred snmpCred) (SNMPFacts, error) {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	client, err := dialer.Dial(ctx, snmp.Target{
		Address: host, Port: uint16(port), Version: cred.version,
		Community: cred.community, User: cred.user,
		AuthProtocol: cred.authProtocol, AuthPass: cred.authPass,
		PrivProtocol: cred.privProtocol, PrivPass: cred.privPass,
		Timeout: dialBudget, Retries: 0,
	})
	if err != nil {
		return SNMPFacts{}, err
	}
	defer func() { _ = client.Close() }()
	vars, err := client.Get(ctx, []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.1.2.0",
		"1.3.6.1.2.1.1.5.0",
		"1.3.6.1.2.1.25.1.1.0",
	})
	if err != nil {
		return SNMPFacts{}, err
	}
	facts := SNMPFacts{
		Port: port, Version: cred.version, Community: cred.community, User: cred.user,
		AuthProtocol: cred.authProtocol, AuthPass: cred.authPass,
		PrivProtocol: cred.privProtocol, PrivPass: cred.privPass,
	}
	for _, v := range vars {
		if !v.OK {
			continue
		}
		switch v.OID {
		case "1.3.6.1.2.1.1.1.0":
			facts.SysDescr = v.Text
		case "1.3.6.1.2.1.1.2.0":
			if v.IsText {
				facts.SysObjectID = v.Text
			}
		case "1.3.6.1.2.1.1.5.0":
			facts.SysName = v.Text
		case "1.3.6.1.2.1.25.1.1.0":
			facts.HostResources = true
		}
	}
	walk, err := client.Walk(ctx, snmp.OIDIfName)
	if err != nil {
		return facts, nil
	}
	for _, v := range walk {
		if v.OK && v.Text != "" {
			facts.Interfaces = append(facts.Interfaces, v.Text)
		}
	}
	return facts, nil
}

func udpReply(ctx context.Context, host string, port int) bool {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	_, _ = conn.Write([]byte{0})
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	return err == nil
}

var errSNMP = errString("probe: snmp")

type errString string

func (e errString) Error() string { return string(e) }
