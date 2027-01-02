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
	"sync"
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
	// resolveParallel bounds hostname lookups when a scan URL has to
	// match a canonical IP against several stale names.
	resolveParallel = 4
)

type resolvedAddr struct {
	ip     string
	lastOK string
	until  time.Time
}

// monitorKey is the store identity of one configured monitor.
// The local host has no address and uses the loopback key. Every other
// monitor uses the canonical IP of its address. A hostname is resolved
// the same way the collectors resolve it. Until that lookup succeeds the
// configured name is the key, matching the collector sample fallback.
func (s *Server) monitorKey(m config.Monitor) string {
	if m.Kind == config.KindHost {
		return collect.HostIdentity
	}
	key := s.targetKey(m.Address)
	if key == "" {
		key = s.lastResolved(m.Address)
	}
	if key == "" {
		return m.Name
	}
	if m.Check != "" {
		return model.CheckTarget(key, m.Check)
	}
	return key
}

// targetKey is the canonical IP collectors write as the target label.
// An IP literal, including a mapped address or host:port, is not looked
// up. A hostname is resolved. An empty result means the address is not
// a store key yet.
func (s *Server) targetKey(address string) string {
	return s.targetKeyContext(context.Background(), address)
}

func (s *Server) targetKeyContext(ctx context.Context, address string) string {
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
	return s.resolveAndStoreContext(ctx, address)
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
// the TTL or a later failed refresh. Page renders use it so a held scan
// stays keyed by the same IP after the cache expires, without waiting
// on DNS.
func (s *Server) lastResolved(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	row := s.resolved[address]
	if row.lastOK != "" {
		return row.lastOK
	}
	return row.ip
}

// pinIdentity is the address identity used for SSH pin lookup. A fresh
// resolve wins. After a failed refresh the last successful IP is kept
// so a hostname target scanned by that IP still finds its pin.
func (s *Server) pinIdentity(address string) string {
	if ip := collect.LiteralIdentity(address); ip != "" {
		return ip
	}
	if ip := s.targetKey(address); ip != "" {
		return ip
	}
	return s.lastResolved(address)
}

// resolveAddresses looks up hostnames with bounded parallelism. Each
// lookup still has resolveTimeout, and a canceled context stops work
// that has not started.
func (s *Server) resolveAddresses(ctx context.Context, addresses []string) []string {
	out := make([]string, len(addresses))
	if len(addresses) == 0 {
		return out
	}
	sem := make(chan struct{}, resolveParallel)
	var wg sync.WaitGroup
	for i, address := range addresses {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i int, address string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			out[i] = s.targetKeyContext(ctx, address)
		}(i, address)
	}
	wg.Wait()
	return out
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
	return s.resolveAndStoreContext(context.Background(), address)
}

func (s *Server) resolveAndStoreContext(ctx context.Context, address string) string {
	now := s.clock.Now()
	lookupCtx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	resolve := s.resolve
	if resolve == nil {
		resolve = defaultResolve
	}
	ip, err := resolve(lookupCtx, address)
	if err != nil {
		if ctx.Err() != nil {
			return ""
		}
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
	lastOK := s.resolved[address].lastOK
	if lastOK == "" {
		lastOK = s.resolved[address].ip
	}
	if ip != "" {
		lastOK = ip
	}
	s.resolved[address] = resolvedAddr{ip: ip, lastOK: lastOK, until: now.Add(ttl)}
	s.keysMu.Unlock()
	return ip
}

func defaultResolve(ctx context.Context, address string) (string, error) {
	return collect.ResolveIdentity(ctx, address, nil)
}
