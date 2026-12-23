// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

const outboundLimit = 4

var (
	errOutboundHost = errors.New("outbound host is not allowed")
	errOutboundBusy = errors.New("too many outbound checks")
)

var metadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("169.254.170.2"),
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("100.100.100.200"),
}

func (s *Server) acquireOutbound(ctx context.Context) error {
	if s.outbound == nil {
		return nil
	}
	select {
	case s.outbound <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return errOutboundBusy
	}
}

func (s *Server) releaseOutbound() {
	if s.outbound == nil {
		return
	}
	select {
	case <-s.outbound:
	default:
	}
}

func (s *Server) checkOutboundHost(ctx context.Context, host string) error {
	return s.checkOutboundTarget(ctx, host, 0, true)
}

func (s *Server) checkOutboundTarget(ctx context.Context, host string, port int, blockListenHost bool) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errOutboundHost
	}
	if err := config.ValidHost(host); err != nil {
		return fmt.Errorf("%w: %s", errOutboundHost, host)
	}
	ips, err := s.outboundIPs(ctx, host)
	if err != nil {
		return err
	}
	cfg := s.config()
	for _, ip := range ips {
		if blockedMetadata(ip) {
			return fmt.Errorf("%w: metadata address", errOutboundHost)
		}
		if blockListenHost && s.blockedListen(cfg.Listen, ip) {
			return fmt.Errorf("%w: barnacle listen address", errOutboundHost)
		}
		if !blockListenHost && port > 0 && s.blockedListenPort(cfg.Listen, ip, port) {
			return fmt.Errorf("%w: barnacle listen address", errOutboundHost)
		}
		if !allowedByCIDR(cfg.Probe.AllowCIDRs, ip) {
			return fmt.Errorf("%w: outside probe.allowCidrs", errOutboundHost)
		}
	}
	return nil
}

func (s *Server) blockedListenPort(listen string, ip net.IP, port int) bool {
	if !s.blockedListen(listen, ip) {
		return false
	}
	if listen == "" {
		listen = config.DefaultListen
	}
	_, rawPort, err := net.SplitHostPort(listen)
	if err != nil {
		return true
	}
	want, err := strconv.Atoi(rawPort)
	if err != nil {
		return true
	}
	return port == want
}

func (s *Server) outboundIPs(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if s.resolve != nil {
		got, err := s.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(got)
		if ip == nil {
			return nil, fmt.Errorf("%w: %s", errOutboundHost, host)
		}
		return []net.IP{ip}, nil
	}
	// Tests inject a fake probe transport and must not need live DNS
	// for hostnames such as switch250. Production leaves Transport nil.
	if s.transport != nil {
		return nil, nil
	}
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s", errOutboundHost, host)
	}
	return addrs, nil
}

func blockedMetadata(ip net.IP) bool {
	for _, banned := range metadataIPs {
		if banned != nil && ip.Equal(banned) {
			return true
		}
	}
	return false
}

func (s *Server) blockedListen(listen string, ip net.IP) bool {
	if listen == "" {
		listen = config.DefaultListen
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		host = listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return ip.IsLoopback()
	}
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed.Equal(ip)
	}
	return false
}

func allowedByCIDR(cidrs []string, ip net.IP) bool {
	if len(cidrs) == 0 {
		return true
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil && network.Contains(ip) {
			return true
		}
		if parsed := net.ParseIP(raw); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}
