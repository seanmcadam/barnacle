// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fake is the in-memory Network for syslog and trap tests.
// It does not bind a socket.
package fake

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/listen"
)

// Packet is one datagram queued for a ListenPacket address.
type Packet struct {
	Data []byte
	From net.Addr
}

// Network records listen calls and returns queued packets and streams.
type Network struct {
	mu       sync.Mutex
	packets  map[string][]Packet
	streams  map[string][]*Stream
	listened []string
}

var _ listen.Network = (*Network)(nil)

// New returns an empty fake network.
func New() *Network {
	return &Network{
		packets: map[string][]Packet{},
		streams: map[string][]*Stream{},
	}
}

// QueuePacket queues one datagram for a later ListenPacket of network and address.
func (n *Network) QueuePacket(network, address string, pkt Packet) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := network + " " + address
	n.packets[key] = append(n.packets[key], pkt)
}

// QueueStream queues one accepted connection for a later Listen of network and address.
func (n *Network) QueueStream(network, address string, s *Stream) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := network + " " + address
	n.streams[key] = append(n.streams[key], s)
}

// Listened returns the listen calls in order, as "network address".
func (n *Network) Listened() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, len(n.listened))
	copy(out, n.listened)
	return out
}

// ListenPacket returns a connection that yields the queued datagrams.
// It does not bind address.
func (n *Network) ListenPacket(network, address string) (listen.PacketConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := network + " " + address
	n.listened = append(n.listened, key)
	pkts := append([]Packet(nil), n.packets[key]...)
	delete(n.packets, key)
	return newPacketConn(pkts), nil
}

// Listen returns a listener that accepts the queued streams.
// It does not bind address.
func (n *Network) Listen(network, address string) (listen.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	key := network + " " + address
	n.listened = append(n.listened, key)
	streams := append([]*Stream(nil), n.streams[key]...)
	delete(n.streams, key)
	return newStreamListener(streams), nil
}

// Stream is one accepted connection. Chunk is the largest Read.
// A zero Chunk reads the whole remainder. Hold keeps Read blocked after
// Data is consumed until Close or the read deadline.
type Stream struct {
	Data   []byte
	Chunk  int
	Remote net.Addr
	Hold   bool

	mu       sync.Mutex
	off      int
	closed   bool
	deadline time.Time
	wake     chan struct{}
}

var _ listen.Conn = (*Stream)(nil)

// Read copies the next chunk of Data.
func (s *Stream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if s.off < len(s.Data) {
			n := len(s.Data) - s.off
			if s.Chunk > 0 && n > s.Chunk {
				n = s.Chunk
			}
			if n > len(p) {
				n = len(p)
			}
			copy(p, s.Data[s.off:s.off+n])
			s.off += n
			s.mu.Unlock()
			return n, nil
		}
		if !s.Hold {
			s.mu.Unlock()
			return 0, io.EOF
		}
		deadline := s.deadline
		wake := s.wakeLocked()
		s.mu.Unlock()
		wait := 30 * time.Millisecond
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, timeoutError{}
			}
			if d < wait {
				wait = d
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-wake:
			timer.Stop()
		case <-timer.C:
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				return 0, timeoutError{}
			}
		}
	}
}

// Close marks the stream finished.
func (s *Stream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.off = len(s.Data)
	if s.wake != nil {
		close(s.wake)
		s.wake = nil
	}
	return nil
}

// Closed reports whether Close has been called.
func (s *Stream) Closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// SetReadDeadline sets the idle read deadline used when Hold is true.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline = t
	if s.wake != nil && !s.closed {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

func (s *Stream) wakeLocked() chan struct{} {
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	return s.wake
}

// RemoteAddr returns the configured peer.
func (s *Stream) RemoteAddr() net.Addr {
	if s.Remote == nil {
		return addr("remote")
	}
	return s.Remote
}

type packetConn struct {
	mu       sync.Mutex
	queue    []Packet
	closed   bool
	deadline time.Time
	wake     chan struct{}
}

func newPacketConn(pkts []Packet) *packetConn {
	return &packetConn{queue: pkts, wake: make(chan struct{})}
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if len(c.queue) > 0 {
			pkt := c.queue[0]
			c.queue = c.queue[1:]
			c.mu.Unlock()
			n := copy(p, pkt.Data)
			from := pkt.From
			if from == nil {
				from = addr("192.0.2.10:9")
			}
			return n, from, nil
		}
		deadline := c.deadline
		wake := c.wake
		c.mu.Unlock()
		wait := 30 * time.Millisecond
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, nil, timeoutError{}
			}
			if d < wait {
				wait = d
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-wake:
			timer.Stop()
		case <-timer.C:
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				return 0, nil, timeoutError{}
			}
		}
	}
}

func (c *packetConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	close(c.wake)
	return nil
}

func (c *packetConn) LocalAddr() net.Addr { return addr("fake") }

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

type streamListener struct {
	mu     sync.Mutex
	queue  []*Stream
	closed bool
	wake   chan struct{}
}

func newStreamListener(streams []*Stream) *streamListener {
	return &streamListener{queue: streams, wake: make(chan struct{})}
}

func (l *streamListener) Accept() (listen.Conn, error) {
	for {
		l.mu.Lock()
		if len(l.queue) > 0 {
			s := l.queue[0]
			l.queue = l.queue[1:]
			l.mu.Unlock()
			return s, nil
		}
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		wake := l.wake
		l.mu.Unlock()
		<-wake
	}
}

func (l *streamListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.wake)
	return nil
}

func (l *streamListener) Addr() net.Addr { return addr("fake") }

type timeoutError struct{}

func (timeoutError) Error() string { return "fake: timeout" }
func (timeoutError) Timeout() bool { return true }

type stringAddr string

func addr(s string) net.Addr { return stringAddr(s) }

func (a stringAddr) Network() string { return "fake" }
func (a stringAddr) String() string  { return string(a) }
