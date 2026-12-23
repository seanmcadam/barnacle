// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package syslog receives RFC 3164 and RFC 5424 messages and writes log
// events. TCP accepts RFC 6587 octet-counting and newline framing. The
// receiver writes to storage and does not read it.
package syslog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

const (
	readWait = 500 * time.Millisecond
	// tcpIdle is how long a TCP client may stay silent before the
	// receiver closes the connection. Each successful read resets it.
	tcpIdle = 2 * time.Minute
	// maxTCPConns caps accepted syslog streams so idle or slow clients
	// cannot exhaust file descriptors.
	maxTCPConns    = 256
	acceptRetryMin = 5 * time.Millisecond
	acceptRetryMax = time.Second
	// Default ingest is generous for a busy LAN switch or two, and
	// still drops a flood before it fills the store.
	defaultIngestRate  = 2000
	defaultIngestBurst = 4000
	// udpQueue is how many datagrams may wait while one message is parsed
	// and stored. The read loop hands the copy off and reads again.
	udpQueue = 256
)

type datagram struct {
	payload []byte
	addr    net.Addr
}

// LogWriter is the storage write the receiver is allowed to call.
type LogWriter interface {
	AppendLogs(ctx context.Context, events []model.LogEvent) error
}

// Alerter stores an alert and notifies. The scheduler implements it.
type Alerter interface {
	Alert(ctx context.Context, al model.Alert) error
}

// Receiver listens for syslog.
// A nil Net uses listen.System. A nil Clock uses the host clock.
type Receiver struct {
	UDP    string
	TCP    string
	Store  LogWriter
	Clock  clock.Clock
	Net    listen.Network
	Rules  []alert.Rule
	Alerts Alerter
	Log    *log.Logger
	// IngestRate is tokens per second. Zero uses defaultIngestRate.
	IngestRate float64
	// IngestBurst is the token bucket size. Zero uses defaultIngestBurst.
	IngestBurst float64

	mu     sync.Mutex
	udp    listen.PacketConn
	tcp    listen.Listener
	conns  map[listen.Conn]struct{}
	connWG sync.WaitGroup
	idle   time.Duration // tests; 0 uses tcpIdle

	rateMu sync.Mutex
	tokens float64
	filled time.Time

	dropMu  sync.Mutex
	dropped uint64
	queue   int // tests; 0 uses udpQueue
}

// Bind opens the configured sockets. Serve reads them until Close or the
// context ends. Bind does not start reading.
func (r *Receiver) Bind() error {
	if r.Store == nil {
		return fmt.Errorf("syslog: store is required")
	}
	netw := r.Net
	if netw == nil {
		netw = listen.System{}
	}
	if r.UDP != "" {
		pc, err := netw.ListenPacket("udp", r.UDP)
		if err != nil {
			return fmt.Errorf("syslog: udp %s: %w", r.UDP, err)
		}
		r.udp = pc
		r.logf("syslog udp %s", pc.LocalAddr())
	}
	if r.TCP != "" {
		ln, err := netw.Listen("tcp", r.TCP)
		if err != nil {
			_ = r.Close()
			return fmt.Errorf("syslog: tcp %s: %w", r.TCP, err)
		}
		r.tcp = ln
		r.logf("syslog tcp %s", ln.Addr())
	}
	if r.udp == nil && r.tcp == nil {
		return fmt.Errorf("syslog: no listen address")
	}
	return nil
}

// Serve reads until ctx is cancelled. Close unblocks it.
func (r *Receiver) Serve(ctx context.Context) error {
	r.mu.Lock()
	udp, tcp := r.udp, r.tcp
	r.mu.Unlock()
	if udp == nil && tcp == nil {
		return nil
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	if udp != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- r.serveUDP(ctx, udp)
		}()
	}
	if tcp != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- r.serveTCP(ctx, tcp)
		}()
	}
	<-ctx.Done()
	_ = r.Close()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil && ctx.Err() == nil {
			return err
		}
	}
	return nil
}

// Close closes the sockets and accepted TCP connections. A second call is a no-op.
func (r *Receiver) Close() error {
	r.mu.Lock()
	var err error
	if r.udp != nil {
		err = r.udp.Close()
		r.udp = nil
	}
	if r.tcp != nil {
		if cerr := r.tcp.Close(); err == nil {
			err = cerr
		}
		r.tcp = nil
	}
	conns := r.takeConnsLocked()
	r.mu.Unlock()
	closeConns(conns)
	return err
}

// SetRules replaces the alert rules. The sockets stay open.
func (r *Receiver) SetRules(rules []alert.Rule) {
	cp := append([]alert.Rule(nil), rules...)
	r.mu.Lock()
	r.Rules = cp
	r.mu.Unlock()
}

func (r *Receiver) rules() []alert.Rule {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alert.Rule(nil), r.Rules...)
}

func (r *Receiver) serveUDP(ctx context.Context, conn listen.PacketConn) error {
	packets := make(chan datagram, r.udpQueueSize())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.consumeUDP(ctx, packets)
	}()
	err := r.readUDP(ctx, conn, packets)
	close(packets)
	wg.Wait()
	return err
}

func (r *Receiver) udpQueueSize() int {
	if r.queue > 0 {
		return r.queue
	}
	return udpQueue
}

func (r *Receiver) consumeUDP(ctx context.Context, packets <-chan datagram) {
	for pkt := range packets {
		if ctx.Err() != nil {
			return
		}
		if err := r.ingest(context.WithoutCancel(ctx), pkt.payload, pkt.addr); err != nil {
			r.logf("syslog udp: %v", err)
		}
	}
}

func (r *Receiver) readUDP(ctx context.Context, conn listen.PacketConn, packets chan<- datagram) error {
	buf := make([]byte, parse.MaxSyslog)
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
			if isTimeout(err) {
				continue
			}
			return err
		}
		if n == 0 {
			continue
		}
		pkt := datagram{
			payload: append([]byte(nil), buf[:n]...),
			addr:    cloneAddr(addr),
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
		r.logf("syslog udp: queue full, dropped %d", n)
	}
}

// Dropped is the number of UDP datagrams discarded because the ingest
// queue was full.
func (r *Receiver) Dropped() uint64 {
	r.dropMu.Lock()
	defer r.dropMu.Unlock()
	return r.dropped
}

func cloneAddr(addr net.Addr) net.Addr {
	if addr == nil {
		return nil
	}
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return addr
	}
	ip := make(net.IP, len(udp.IP))
	copy(ip, udp.IP)
	return &net.UDPAddr{IP: ip, Port: udp.Port, Zone: udp.Zone}
}

func (r *Receiver) serveTCP(ctx context.Context, ln listen.Listener) error {
	defer r.waitConns()
	var backoff time.Duration
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			r.logf("syslog tcp accept: %v", err)
			if backoff == 0 {
				backoff = acceptRetryMin
			} else {
				backoff *= 2
				if backoff > acceptRetryMax {
					backoff = acceptRetryMax
				}
			}
			if !waitRetry(ctx, backoff) {
				return nil
			}
			continue
		}
		backoff = 0
		if !r.trackConn(conn) {
			_ = conn.Close()
			r.logf("syslog tcp: connection limit reached")
			continue
		}
		r.connWG.Add(1)
		go func() {
			defer r.connWG.Done()
			defer r.untrackConn(conn)
			r.serveConn(ctx, conn)
		}()
	}
}

func (r *Receiver) serveConn(ctx context.Context, conn listen.Conn) {
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 512)
	remote := conn.RemoteAddr()
	idle := r.tcpIdle()
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			var ferr error
			buf, ferr = r.drain(ctx, buf, remote)
			if ferr != nil {
				r.logf("syslog tcp: %v", ferr)
				return
			}
		}
		if err != nil {
			if isTimeout(err) {
				r.logf("syslog tcp: idle timeout from %s", hostOf(remote))
				return
			}
			if err == io.EOF {
				frame, ferr := flushFrame(buf)
				if ferr != nil {
					r.logf("syslog tcp: %v", ferr)
					return
				}
				if len(frame) > 0 {
					if ierr := r.ingest(ctx, frame, remote); ierr != nil {
						r.logf("syslog tcp: %v", ierr)
					}
				}
			}
			return
		}
	}
}

func (r *Receiver) tcpIdle() time.Duration {
	if r.idle > 0 {
		return r.idle
	}
	return tcpIdle
}

func (r *Receiver) trackConn(conn listen.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tcp == nil {
		return false
	}
	if len(r.conns) >= maxTCPConns {
		return false
	}
	if r.conns == nil {
		r.conns = map[listen.Conn]struct{}{}
	}
	r.conns[conn] = struct{}{}
	return true
}

func (r *Receiver) untrackConn(conn listen.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, conn)
}

func (r *Receiver) takeConnsLocked() []listen.Conn {
	if len(r.conns) == 0 {
		r.conns = nil
		return nil
	}
	out := make([]listen.Conn, 0, len(r.conns))
	for conn := range r.conns {
		out = append(out, conn)
	}
	r.conns = nil
	return out
}

func (r *Receiver) waitConns() {
	r.mu.Lock()
	conns := r.takeConnsLocked()
	r.mu.Unlock()
	closeConns(conns)
	r.connWG.Wait()
}

func closeConns(conns []listen.Conn) {
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func waitRetry(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *Receiver) drain(ctx context.Context, buf []byte, remote net.Addr) ([]byte, error) {
	for {
		frame, rest, needMore, err := nextFrame(buf)
		if err != nil {
			return nil, err
		}
		if needMore {
			return rest, nil
		}
		if len(frame) == 0 {
			buf = rest
			continue
		}
		if err := r.ingest(ctx, frame, remote); err != nil {
			r.logf("syslog tcp: %v", err)
		}
		buf = rest
	}
}

func (r *Receiver) ingest(ctx context.Context, payload []byte, remote net.Addr) error {
	if !r.allowIngest() {
		return nil
	}
	now := r.now()
	msg, err := parse.ParseSyslog(payload, now)
	if err != nil {
		return err
	}
	if msg.Host == "" {
		msg.Host = hostOf(remote)
	}
	event := model.LogEvent{
		Time:     msg.Time,
		Host:     msg.Host,
		Facility: msg.Facility,
		Severity: msg.Severity,
		Message:  msg.Message,
	}
	if err := r.Store.AppendLogs(ctx, []model.LogEvent{event}); err != nil {
		return err
	}
	if r.Alerts == nil {
		return nil
	}
	for _, al := range alert.MatchLog(r.rules(), event) {
		if err := r.Alerts.Alert(ctx, al); err != nil {
			return err
		}
	}
	return nil
}

func (r *Receiver) allowIngest() bool {
	rate := r.IngestRate
	if rate <= 0 {
		rate = defaultIngestRate
	}
	burst := r.IngestBurst
	if burst <= 0 {
		burst = defaultIngestBurst
	}
	now := r.now()
	r.rateMu.Lock()
	defer r.rateMu.Unlock()
	if r.filled.IsZero() {
		r.tokens = burst
		r.filled = now
	}
	elapsed := now.Sub(r.filled).Seconds()
	if elapsed > 0 {
		r.tokens += elapsed * rate
		if r.tokens > burst {
			r.tokens = burst
		}
		r.filled = now
	}
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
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

func hostOf(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
