// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	// resolveTimeout bounds one hostname lookup on a page read.
	// Collectors use the same preference: an IPv4 answer wins.
	resolveTimeout = 2 * time.Second
	// resolveTTL keeps a successful lookup so the next page does not
	// wait on DNS. A later change of that address is a new target key.
	resolveTTL = time.Minute
	// resolveFailTTL keeps a failed lookup from adding a timeout to
	// every click, and still retries before the next minute.
	resolveFailTTL = 5 * time.Second
)

type resolvedAddr struct {
	ip    string
	until time.Time
}

// monitorKey is the store identity of one configured monitor.
// The local host has no address and uses the loopback key. Every other
// monitor uses the canonical IP of its address. A hostname is resolved
// the same way the collectors resolve it.
func (s *Server) monitorKey(m config.Monitor) string {
	if m.Kind == config.KindHost {
		return collect.HostIdentity
	}
	key := s.targetKey(m.Address)
	if m.Check != "" && key != "" {
		return model.CheckTarget(key, m.Check)
	}
	return key
}

// targetKey is the canonical IP collectors write as the target label.
// An IP literal, including a mapped address or host:port, is not looked
// up. A hostname is resolved. An empty result means the address is not
// a store key yet.
func (s *Server) targetKey(address string) string {
	if ip := collect.LiteralIdentity(address); ip != "" {
		return ip
	}
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	now := s.clock.Now()
	s.keysMu.Lock()
	if row, ok := s.resolved[address]; ok && now.Before(row.until) {
		ip := row.ip
		s.keysMu.Unlock()
		return ip
	}
	s.keysMu.Unlock()
	return s.resolveAndStore(address)
}

// pageKey is the store identity used while rendering the homepage.
// An IP literal is canonicalized and is not looked up. A hostname uses
// a cached answer when one is still fresh. A cache miss starts a lookup
// and returns immediately, so drawing the page does not wait on DNS.
func (s *Server) pageKey(address string) string {
	if ip := collect.LiteralIdentity(address); ip != "" {
		return ip
	}
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if ip, ok := s.cachedKey(address); ok {
		return ip
	}
	s.resolveLater(address)
	return ""
}

func (s *Server) cachedKey(address string) (string, bool) {
	now := s.clock.Now()
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	row, ok := s.resolved[address]
	if !ok || !now.Before(row.until) {
		return "", false
	}
	return row.ip, true
}

// lastResolved is the last successful hostname answer, including after
// the TTL. Page renders use it so a held scan stays keyed by the same
// IP after the cache expires, without waiting on DNS.
func (s *Server) lastResolved(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	return s.resolved[address].ip
}

func (s *Server) resolveLater(address string) {
	s.keysMu.Lock()
	if s.resolving == nil {
		s.resolving = map[string]struct{}{}
	}
	if _, busy := s.resolving[address]; busy {
		s.keysMu.Unlock()
		return
	}
	s.resolving[address] = struct{}{}
	s.keysMu.Unlock()
	go func() {
		defer func() {
			s.keysMu.Lock()
			delete(s.resolving, address)
			s.keysMu.Unlock()
		}()
		s.resolveAndStore(address)
	}()
}

func (s *Server) resolveAndStore(address string) string {
	now := s.clock.Now()
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	resolve := s.resolve
	if resolve == nil {
		resolve = defaultResolve
	}
	ip, err := resolve(ctx, address)
	if err != nil {
		ip = ""
	} else if canon, cerr := model.CanonicalIP(ip); cerr == nil {
		ip = canon
	}
	ttl := resolveFailTTL
	if ip != "" {
		ttl = resolveTTL
	}
	s.keysMu.Lock()
	if s.resolved == nil {
		s.resolved = map[string]resolvedAddr{}
	}
	s.resolved[address] = resolvedAddr{ip: ip, until: now.Add(ttl)}
	s.keysMu.Unlock()
	return ip
}

func defaultResolve(ctx context.Context, address string) (string, error) {
	return collect.ResolveIdentity(ctx, address, nil)
}
