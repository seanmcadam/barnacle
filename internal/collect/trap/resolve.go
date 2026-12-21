// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package trap

import (
	"context"
	"net"
	"time"
)

type cachedName struct {
	ips []net.IP
	at  time.Time
}

type lookupCall struct {
	done chan struct{}
	ips  []net.IP
}

func (r *Receiver) lookupHost(ctx context.Context, host string) []net.IP {
	now := r.now()
	ttl := r.ttl()
	r.cacheMu.Lock()
	r.initCacheLocked()
	if ent, ok := r.names[host]; ok {
		ips := cloneIPs(ent.ips)
		stale := now.Sub(ent.at) >= ttl
		r.cacheMu.Unlock()
		if stale {
			r.refreshHost(host)
		}
		return ips
	}
	if call, ok := r.flight[host]; ok {
		r.cacheMu.Unlock()
		select {
		case <-call.done:
			return cloneIPs(call.ips)
		case <-ctx.Done():
			return nil
		}
	}
	call := &lookupCall{done: make(chan struct{})}
	r.flight[host] = call
	r.cacheMu.Unlock()

	ips := r.doLookup(ctx, host)

	r.cacheMu.Lock()
	r.names[host] = cachedName{ips: cloneIPs(ips), at: r.now()}
	call.ips = ips
	delete(r.flight, host)
	close(call.done)
	r.cacheMu.Unlock()
	return cloneIPs(ips)
}

func (r *Receiver) doLookup(ctx context.Context, host string) []net.IP {
	resolver := r.Resolver
	if resolver == nil {
		resolver = GoResolver{}
	}
	ips, err := resolver.Lookup(ctx, host)
	if err != nil {
		r.logf("trap: resolve %s: %v", host, err)
		return nil
	}
	return ips
}

func (r *Receiver) prefetch(devices []Device) {
	seen := map[string]struct{}{}
	for _, dev := range devices {
		if dev.Address == "" || net.ParseIP(dev.Address) != nil {
			continue
		}
		if _, ok := seen[dev.Address]; ok {
			continue
		}
		seen[dev.Address] = struct{}{}
		r.refreshHost(dev.Address)
	}
}

func (r *Receiver) refreshHost(host string) {
	r.cacheMu.Lock()
	r.initCacheLocked()
	if _, ok := r.flight[host]; ok {
		r.cacheMu.Unlock()
		return
	}
	call := &lookupCall{done: make(chan struct{})}
	r.flight[host] = call
	r.cacheMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ips := r.doLookup(ctx, host)
		r.cacheMu.Lock()
		r.names[host] = cachedName{ips: cloneIPs(ips), at: r.now()}
		call.ips = ips
		delete(r.flight, host)
		close(call.done)
		r.cacheMu.Unlock()
	}()
}

func (r *Receiver) dropUnusedNames(devices []Device) {
	keep := map[string]struct{}{}
	for _, dev := range devices {
		if dev.Address == "" || net.ParseIP(dev.Address) != nil {
			continue
		}
		keep[dev.Address] = struct{}{}
	}
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	for host := range r.names {
		if _, ok := keep[host]; !ok {
			delete(r.names, host)
		}
	}
}

func (r *Receiver) initCacheLocked() {
	if r.names == nil {
		r.names = map[string]cachedName{}
	}
	if r.flight == nil {
		r.flight = map[string]*lookupCall{}
	}
}

func (r *Receiver) ttl() time.Duration {
	if r.nameTTL > 0 {
		return r.nameTTL
	}
	return resolveTTL
}

func cloneIPs(in []net.IP) []net.IP {
	if in == nil {
		return nil
	}
	out := make([]net.IP, len(in))
	for i, ip := range in {
		if ip == nil {
			continue
		}
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		out[i] = cp
	}
	return out
}
