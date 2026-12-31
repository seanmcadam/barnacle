// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package trap receives SNMP traps and writes trap events.
//
// linkDown and linkUp for a known interface are handed to a Linker, which
// is the scheduler: it owns the up/down state and is allowed to read the
// store. This package only writes traps. Device names are resolved off
// the UDP read loop, so a slow resolver cannot stall the socket.
package trap

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/netutil"
	"github.com/seanmcadam/barnacle/internal/parse"
)

const (
	readWait = 500 * time.Millisecond
	// trapQueue is how many datagrams may wait while one trap is stored
	// or its device name is resolved. The read loop hands the copy off
	// and reads again; it does not wait for DNS.
	trapQueue = 256
	// resolveTTL is how long a hostname-to-IP answer is reused. A stale
	// answer is still used on the trap path while a refresh runs.
	resolveTTL = 30 * time.Second
)

type datagram struct {
	payload []byte
	addr    net.Addr
}

// TrapWriter is the storage write the receiver is allowed to call.
type TrapWriter interface {
	AppendTraps(ctx context.Context, traps []model.TrapEvent) error
}

// Alerter stores an alert and notifies. The scheduler implements it.
type Alerter interface {
	Alert(ctx context.Context, al model.Alert) error
}

// Linker applies one linkUp or linkDown to the up/down state machine.
// up is true for linkUp. target is model.LinkTarget of the canonical IP
// and the interface name.
type Linker interface {
	ApplyLink(ctx context.Context, target string, up bool, at time.Time) error
}

// Resolver looks up a device address. Tests pass a fake.
type Resolver interface {
	Lookup(ctx context.Context, host string) ([]net.IP, error)
}

// GoResolver uses the host resolver.
type GoResolver struct{}

var _ Resolver = GoResolver{}

// Lookup returns the host's A and AAAA records.
func (GoResolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// Receiver listens for SNMP traps on one UDP socket.
type Receiver struct {
	Listen   string
	Store    TrapWriter
	Clock    clock.Clock
	Net      listen.Network
	Rules    []alert.Rule
	Alerts   Alerter
	Links    Linker
	Devices  []Device
	Security parse.Security
	Resolver Resolver
	Log      *log.Logger

	mu   sync.Mutex
	conn listen.PacketConn

	cacheMu sync.Mutex
	names   map[string]cachedName
	flight  map[string]*lookupCall
	nameTTL time.Duration // tests; 0 uses resolveTTL

	dropMu  sync.Mutex
	dropped uint64
}

// Bind opens the UDP socket.
func (r *Receiver) Bind() error {
	if r.Store == nil {
		return fmt.Errorf("trap: store is required")
	}
	if r.Listen == "" {
		return fmt.Errorf("trap: no listen address")
	}
	netw := r.Net
	if netw == nil {
		netw = listen.System{}
	}
	pc, err := netw.ListenPacket("udp", r.Listen)
	if err != nil {
		return fmt.Errorf("trap: udp %s: %w", r.Listen, err)
	}
	r.conn = pc
	r.logf("trap udp %s", pc.LocalAddr())
	return nil
}

// Serve reads until ctx is cancelled.
func (r *Receiver) Serve(ctx context.Context) error {
	r.mu.Lock()
	conn := r.conn
	r.mu.Unlock()
	if conn == nil {
		return nil
	}
	r.prefetch(r.devices())
	errCh := make(chan error, 1)
	go func() {
		errCh <- r.serve(ctx, conn)
	}()
	select {
	case <-ctx.Done():
		_ = r.Close()
		err := <-errCh
		if err != nil && ctx.Err() == nil {
			return err
		}
		return nil
	case err := <-errCh:
		_ = r.Close()
		return err
	}
}

// Close closes the socket.
func (r *Receiver) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn == nil {
		return nil
	}
	err := r.conn.Close()
	r.conn = nil
	return err
}

// SetRules replaces the alert rules. The socket stays open.
func (r *Receiver) SetRules(rules []alert.Rule) {
	cp := append([]alert.Rule(nil), rules...)
	r.mu.Lock()
	r.Rules = cp
	r.mu.Unlock()
}

// SetDevices replaces the interface map used for linkUp and linkDown.
func (r *Receiver) SetDevices(devices []Device) {
	cp := make([]Device, len(devices))
	for i, dev := range devices {
		dev.Ifaces = append([]Iface(nil), dev.Ifaces...)
		cp[i] = dev
	}
	r.mu.Lock()
	r.Devices = cp
	r.mu.Unlock()
	r.dropUnusedNames(cp)
	r.prefetch(cp)
}

// SetSecurity replaces the v1, v2c, and v3 credentials.
func (r *Receiver) SetSecurity(sec parse.Security) {
	r.mu.Lock()
	r.Security = sec
	r.mu.Unlock()
}

func (r *Receiver) rules() []alert.Rule {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alert.Rule(nil), r.Rules...)
}

func (r *Receiver) devices() []Device {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Device(nil), r.Devices...)
}

func (r *Receiver) security() parse.Security {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Security
}

func (r *Receiver) serve(ctx context.Context, conn listen.PacketConn) error {
	packets := make(chan datagram, trapQueue)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.consume(ctx, packets)
	}()
	err := r.read(ctx, conn, packets)
	close(packets)
	wg.Wait()
	return err
}

func (r *Receiver) consume(ctx context.Context, packets <-chan datagram) {
	// A datagram already taken from the socket is stored even when the
	// listener is stopping. Lookup keeps its own timeout. Packets still
	// queued are left unread so shutdown does not wait on every name.
	for pkt := range packets {
		if ctx.Err() != nil {
			return
		}
		r.consumeOne(ctx, pkt)
	}
}

func (r *Receiver) consumeOne(ctx context.Context, pkt datagram) {
	defer func() {
		if rec := recover(); rec != nil {
			r.logf("trap: panic: %v", rec)
		}
	}()
	if err := r.ingest(context.WithoutCancel(ctx), pkt.payload, pkt.addr); err != nil {
		r.logf("trap: %v", err)
	}
}

func (r *Receiver) read(ctx context.Context, conn listen.PacketConn, packets chan<- datagram) error {
	buf := make([]byte, parse.MaxTrapPacket)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(readWait))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		if n == 0 {
			continue
		}
		pkt := datagram{
			payload: append([]byte(nil), buf[:n]...),
			addr:    netutil.CloneAddr(addr),
		}
		select {
		case packets <- pkt:
		case <-ctx.Done():
			return nil
		default:
			r.noteDrop()
		}
	}
}

func (r *Receiver) noteDrop() {
	r.dropMu.Lock()
	r.dropped++
	n := r.dropped
	r.dropMu.Unlock()
	if n == 1 || n%100 == 0 {
		r.logf("trap udp: queue full, dropped %d", n)
	}
}

// Dropped is the number of UDP datagrams discarded because the ingest
// queue was full.
func (r *Receiver) Dropped() uint64 {
	r.dropMu.Lock()
	defer r.dropMu.Unlock()
	return r.dropped
}

func (r *Receiver) ingest(ctx context.Context, payload []byte, addr net.Addr) error {
	decoded, err := parse.ParseTrap(payload, r.security())
	if err != nil {
		return err
	}
	now := r.now()
	source := ""
	if ip := netutil.IPFromAddr(addr); ip != nil {
		source = ip.String()
	}
	binds := make([]model.VarBind, len(decoded.VarBinds))
	for i, vb := range decoded.VarBinds {
		binds[i] = model.VarBind{OID: vb.OID, Value: vb.Value}
	}
	event := model.TrapEvent{
		Time:     now,
		Source:   source,
		OID:      decoded.OID,
		Name:     decoded.Name,
		VarBinds: binds,
	}
	if err := r.Store.AppendTraps(ctx, []model.TrapEvent{event}); err != nil {
		return err
	}
	if r.Alerts != nil {
		for _, al := range alert.MatchTrap(r.rules(), event, alert.TrapText(event)) {
			if err := r.Alerts.Alert(ctx, al); err != nil {
				return err
			}
		}
	}
	return r.applyLink(ctx, decoded, addr, now)
}

func (r *Receiver) applyLink(ctx context.Context, decoded parse.Trap, addr net.Addr, now time.Time) error {
	if r.Links == nil {
		return nil
	}
	var up bool
	switch decoded.Name {
	case "linkDown":
		up = false
	case "linkUp":
		up = true
	default:
		return nil
	}
	index, ok := decoded.IfIndex()
	if !ok {
		return nil
	}
	devices := r.devices()
	resolved := r.resolve(ctx, devices)
	target, ok := MatchInterface(devices, candidates(addr, decoded.Agent), resolved, index)
	if !ok {
		return nil
	}
	return r.Links.ApplyLink(ctx, target, up, now)
}

func (r *Receiver) resolve(ctx context.Context, devices []Device) map[string][]net.IP {
	out := map[string][]net.IP{}
	for _, dev := range devices {
		if dev.Address == "" || net.ParseIP(dev.Address) != nil {
			continue
		}
		if _, ok := out[dev.Address]; ok {
			continue
		}
		out[dev.Address] = r.lookupHost(ctx, dev.Address)
	}
	return out
}

func candidates(addr net.Addr, agent string) []net.IP {
	var out []net.IP
	if ip := netutil.IPFromAddr(addr); ip != nil {
		out = append(out, ip)
	}
	if ip := net.ParseIP(agent); ip != nil {
		out = append(out, ip)
	}
	return out
}

func (r *Receiver) now() time.Time {
	if r.Clock != nil {
		return r.Clock.Now()
	}
	return clock.Real{}.Now()
}

func (r *Receiver) logf(format string, args ...any) {
	if r.Log != nil {
		r.Log.Printf(format, args...)
	}
}
