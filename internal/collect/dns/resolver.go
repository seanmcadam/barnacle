// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// stdResolver dials the configured server with the pure Go resolver.
// PreferGo keeps the lookup on the Go resolver. This binary is built with
// CGO_ENABLED=0, so there is no cgo resolver to fall back to.
type stdResolver struct{}

func (stdResolver) Resolve(ctx context.Context, query Query) (Answer, error) {
	addr, err := serverAddr(query.Server)
	if err != nil {
		return Answer{}, err
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Always query the configured server. The host's resolv.conf
			// is not the check. Honor network so a truncated UDP reply
			// can retry over TCP.
			return stdResolver{}.Dial(ctx, network, addr)
		},
	}
	switch query.Type {
	case TypeA:
		return lookupIPs(ctx, resolver, "ip4", query.Name)
	case TypeAAAA:
		return lookupIPs(ctx, resolver, "ip6", query.Name)
	case TypeCNAME:
		name, err := resolver.LookupCNAME(ctx, query.Name)
		if err != nil {
			return notFound(err)
		}
		if name == "" {
			return Answer{NXDOMAIN: true}, nil
		}
		return Answer{Values: []string{name}}, nil
	case TypeMX:
		records, err := resolver.LookupMX(ctx, query.Name)
		if err != nil {
			return notFound(err)
		}
		values := make([]string, 0, len(records))
		for _, record := range records {
			values = append(values, fmt.Sprintf("%d %s", record.Pref, record.Host))
		}
		return Answer{Values: values}, nil
	case TypeTXT:
		records, err := resolver.LookupTXT(ctx, query.Name)
		if err != nil {
			return notFound(err)
		}
		return Answer{Values: records}, nil
	case TypeNS:
		records, err := resolver.LookupNS(ctx, query.Name)
		if err != nil {
			return notFound(err)
		}
		values := make([]string, 0, len(records))
		for _, record := range records {
			values = append(values, record.Host)
		}
		return Answer{Values: values}, nil
	case TypePTR:
		if net.ParseIP(query.Name) == nil {
			return Answer{}, fmt.Errorf("dns: ptr %q is not an address", query.Name)
		}
		records, err := resolver.LookupAddr(ctx, query.Name)
		if err != nil {
			return notFound(err)
		}
		return Answer{Values: records}, nil
	default:
		return Answer{}, fmt.Errorf("dns: type %s", query.Type)
	}
}

// Dial opens a connection to a DNS server.
// network is the transport the resolver requested, such as udp, tcp,
// udp4, or tcp6. The address family follows address: a hostname or an
// IPv4 server uses IPv4, and an IPv6 literal uses IPv6. A dual-stack
// dial can pick an unreachable IPv6 address and wait out the whole check.
func (stdResolver) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, queryNetwork(network, address), address)
}

func lookupIPs(ctx context.Context, resolver *net.Resolver, network, name string) (Answer, error) {
	ips, err := resolver.LookupIP(ctx, network, name)
	if err != nil {
		return notFound(err)
	}
	values := make([]string, 0, len(ips))
	for _, ip := range ips {
		values = append(values, ip.String())
	}
	if len(values) == 0 {
		return Answer{NXDOMAIN: true}, nil
	}
	return Answer{Values: values}, nil
}

func notFound(err error) (Answer, error) {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return Answer{NXDOMAIN: true}, nil
	}
	return Answer{}, err
}

func queryNetwork(network, addr string) string {
	proto := "udp"
	if strings.HasPrefix(strings.ToLower(network), "tcp") {
		proto = "tcp"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return proto + "4"
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return proto + "6"
	}
	return proto + "4"
}

func serverAddr(server string) (string, error) {
	if server == "" {
		return "", fmt.Errorf("dns: empty server")
	}
	if host, port, err := net.SplitHostPort(server); err == nil {
		n, nerr := strconv.Atoi(port)
		if nerr != nil || n < 1 || n > 65535 || host == "" {
			return "", fmt.Errorf("dns: server %q", server)
		}
		return server, nil
	}
	return net.JoinHostPort(server, "53"), nil
}
