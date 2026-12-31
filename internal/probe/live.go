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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/netutil"
	"github.com/seanmcadam/barnacle/internal/parse"
)

const (
	dialBudget = 500 * time.Millisecond
	snmpBudget = 2 * time.Second
)

// Live dials the network. A zero Live is ready to use.
type Live struct {
	Pinger ping.Pinger
	Dialer snmp.Dialer
	// DNSPort is the UDP port DNS queries. Zero uses 53.
	DNSPort int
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
	if !netutil.IsIP(host) {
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

// UDPOpen reports whether SNMP (161) or DNS (53) answered.
// Port 161 tries cfg, so a community saved on another target can mark
// this host open. An empty config can only succeed with public.
func (l Live) UDPOpen(ctx context.Context, host string, port int, cfg config.Config) (bool, error) {
	switch port {
	case 161:
		_, err := l.SNMP(ctx, host, port, cfg)
		return err == nil, nil
	case 53:
		ok, err := l.DNS(ctx, host)
		if err != nil {
			return false, nil
		}
		return ok, nil
	}
	return false, nil
}

// SNMP reads sysDescr, sysObjectID, sysName, interface names, and
// hrSystemUptime. Names come from ifXTable ifName, then ifTable ifDescr
// for any index ifName did not list. The walk keeps at most maxIfaces
// names. v2c communities already in the config are tried before v3
// users. An empty config tries the community public.
func (l Live) SNMP(ctx context.Context, host string, port int, cfg config.Config) (SNMPFacts, error) {
	dialer := l.Dialer
	if dialer == nil {
		dialer = snmp.GoSNMP{}
	}
	var last error
	for _, cred := range snmpCredsFor(ctx, host, cfg) {
		if err := ctx.Err(); err != nil {
			if last == nil {
				last = err
			}
			break
		}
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
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: transport,
	}
	res, err := client.Do(req)
	if err != nil {
		return HTTPFacts{Err: err.Error()}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	facts := HTTPFacts{Status: res.StatusCode, Server: res.Header.Get("Server"), Body: string(body)}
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
func (l Live) DNS(ctx context.Context, server string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, dialBudget)
	defer cancel()
	port := l.DNSPort
	if port <= 0 {
		port = 53
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "udp", net.JoinHostPort(server, strconv.Itoa(port)))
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

// SNMPGet reads the named OIDs with the credentials that already
// answered during the scan. Missing instances stay OK=false.
func (l Live) SNMPGet(ctx context.Context, host string, port int, facts SNMPFacts, oids []string) ([]SNMPValue, error) {
	client, ctx, cancel, err := l.snmpClient(ctx, host, port, facts)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = client.Close() }()
	vars, err := client.Get(ctx, oids)
	if err != nil {
		return nil, err
	}
	out := make([]SNMPValue, len(vars))
	for i, v := range vars {
		out[i] = SNMPValue{OID: v.OID, Text: v.Text, Uint: v.Uint, OK: v.OK, IsText: v.IsText}
	}
	return out, nil
}

// SNMPCounters reads interface bandwidth and error counters with the
// credentials that already answered during the scan.
func (l Live) SNMPCounters(ctx context.Context, host string, port int, facts SNMPFacts, ifaces []snmp.Iface) ([]snmp.IfaceCounters, error) {
	client, ctx, cancel, err := l.snmpClient(ctx, host, port, facts)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = client.Close() }()
	return snmp.ReadCounters(ctx, client, ifaces)
}

func (l Live) snmpClient(ctx context.Context, host string, port int, facts SNMPFacts) (snmp.Client, context.Context, context.CancelFunc, error) {
	dialer := l.Dialer
	if dialer == nil {
		dialer = snmp.GoSNMP{}
	}
	ctx, cancel := context.WithTimeout(ctx, snmpBudget)
	version := facts.Version
	if version == "" {
		version = config.SNMPV2c
	}
	client, err := dialer.Dial(ctx, snmp.Target{
		Address: host, Port: uint16(port), Version: version,
		Community: facts.Community, User: facts.User,
		AuthProtocol: facts.AuthProtocol, AuthPass: facts.AuthPass,
		PrivProtocol: facts.PrivProtocol, PrivPass: facts.PrivPass,
		Timeout: snmpBudget, Retries: 0,
	})
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return client, ctx, cancel, nil
}

// StarlinkStatus reads dish get_status. It is read-only.
func (Live) StarlinkStatus(ctx context.Context, addr string) (StarlinkStatus, error) {
	got, err := starlink.ReadDishStatus(ctx, addr)
	if err != nil {
		return StarlinkStatus{}, err
	}
	return StarlinkStatus{
		HardwareVersion: got.HardwareVersion, SoftwareVersion: got.SoftwareVersion,
		State: got.State, UptimeS: got.UptimeS,
		CurrentlyObstructed: got.CurrentlyObstructed, FractionObstructed: got.FractionObstructed,
		PopPingLatencyMs: got.PopPingLatencyMs, PopPingDropRate: got.PopPingDropRate,
	}, nil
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

// snmpCredsFor lists credentials for host. v2c communities are tried
// before v3 users, so a long v3 list cannot spend the probe budget first.
// The matching target's own communities and users come first within each
// version, so a per-target scan uses that entry's saved SNMP settings as
// the default. Other targets stay in file order. A trap user is tried
// with v3; otherwise a trap community is tried with v2c. An empty config
// tries the community public. Secrets stay in this list and are not
// copied into HTML.
func snmpCredsFor(ctx context.Context, host string, cfg config.Config) []snmpCred {
	var matchV2, matchV3, v2c, v3 []snmpCred
	seen := map[string]bool{}
	add := func(list *[]snmpCred, cred snmpCred) {
		key := cred.version + "\x00" + cred.community + "\x00" + cred.user
		if seen[key] {
			return
		}
		seen[key] = true
		*list = append(*list, cred)
	}
	for _, target := range cfg.Targets {
		if target.SNMP == nil {
			continue
		}
		cred := credFrom(target.SNMP)
		matched := host != "" && hostMatchesTarget(ctx, host, target)
		if cred.version == config.SNMPV3 {
			if matched {
				add(&matchV3, cred)
				continue
			}
			add(&v3, cred)
			continue
		}
		if matched {
			add(&matchV2, cred)
			continue
		}
		add(&v2c, cred)
	}
	if cfg.Traps.User != "" {
		add(&v3, snmpCred{
			version: config.SNMPV3, user: cfg.Traps.User,
			authProtocol: cfg.Traps.AuthProtocol, authPass: cfg.Traps.AuthPass,
			privProtocol: cfg.Traps.PrivProtocol, privPass: cfg.Traps.PrivPass,
		})
	} else if cfg.Traps.Community != "" {
		add(&v2c, snmpCred{version: config.SNMPV2c, community: cfg.Traps.Community})
	}
	if len(matchV2) == 0 && len(matchV3) == 0 && len(v2c) == 0 && len(v3) == 0 {
		add(&v2c, snmpCred{version: config.SNMPV2c, community: "public"})
	}
	out := append(matchV2, v2c...)
	out = append(out, matchV3...)
	return append(out, v3...)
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
	ctx, cancel := context.WithTimeout(ctx, snmpBudget)
	defer cancel()
	client, err := dialer.Dial(ctx, snmp.Target{
		Address: host, Port: uint16(port), Version: cred.version,
		Community: cred.community, User: cred.user,
		AuthProtocol: cred.authProtocol, AuthPass: cred.authPass,
		PrivProtocol: cred.privProtocol, PrivPass: cred.privPass,
		Timeout: snmpBudget, Retries: 0,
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
			facts.SysObjectID = v.Text
		case "1.3.6.1.2.1.1.5.0":
			facts.SysName = v.Text
		case "1.3.6.1.2.1.25.1.1.0":
			facts.HostResources = true
		}
	}
	facts.Interfaces, facts.Indexes = interfaceNames(ctx, client)
	return facts, nil
}

// interfaceNames walks ifXTable ifName and ifTable ifDescr. ifName wins
// when both tables name the same ifIndex. An empty result is left empty
// so the caller can decide what to suggest. Indexes are the ifIndex
// values from the walk OIDs. At most maxIfaces names are kept.
func interfaceNames(ctx context.Context, client snmp.Client) ([]string, []int) {
	byIndex := map[int]string{}
	names, indexes, err := walkNames(ctx, client, snmp.OIDIfName)
	if err == nil {
		mergeIface(byIndex, names, indexes)
	}
	descr, descrIdx, derr := walkNames(ctx, client, snmp.OIDIfDescr)
	if derr == nil {
		mergeIface(byIndex, descr, descrIdx)
	}
	if len(byIndex) == 0 {
		if err == nil && len(names) > 0 {
			return capIfaces(names, indexes)
		}
		return capIfaces(descr, descrIdx)
	}
	order := make([]int, 0, len(byIndex))
	for index := range byIndex {
		order = append(order, index)
	}
	sort.Ints(order)
	if len(order) > maxIfaces {
		order = order[:maxIfaces]
	}
	outNames := make([]string, len(order))
	outIdx := make([]int, len(order))
	for i, index := range order {
		outNames[i] = byIndex[index]
		outIdx[i] = index
	}
	return outNames, outIdx
}

func mergeIface(dst map[int]string, names []string, indexes []int) {
	for i, name := range names {
		if name == "" || i >= len(indexes) || indexes[i] <= 0 {
			continue
		}
		if _, ok := dst[indexes[i]]; ok {
			continue
		}
		dst[indexes[i]] = name
	}
}

func capIfaces(names []string, indexes []int) ([]string, []int) {
	if len(names) > maxIfaces {
		names = names[:maxIfaces]
		if len(indexes) > maxIfaces {
			indexes = indexes[:maxIfaces]
		}
	}
	return names, indexes
}

func walkNames(ctx context.Context, client snmp.Client, oid string) ([]string, []int, error) {
	walk, err := client.Walk(ctx, oid)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	var indexes []int
	for _, v := range walk {
		if v.OK && v.Text != "" {
			index, ok := oidIndex(v.OID, oid)
			if !ok {
				continue
			}
			names = append(names, v.Text)
			indexes = append(indexes, index)
			if len(names) >= maxIfaces {
				break
			}
		}
	}
	return names, indexes, nil
}

func oidIndex(oid, base string) (int, bool) {
	oid = strings.TrimPrefix(oid, ".")
	base = strings.TrimPrefix(base, ".")
	prefix := base + "."
	if !strings.HasPrefix(oid, prefix) {
		return 0, false
	}
	rest := oid[len(prefix):]
	if rest == "" || strings.Contains(rest, ".") {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

var errSNMP = errors.New("probe: snmp")
