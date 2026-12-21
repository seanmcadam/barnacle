// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package listen is the network seam for the syslog and trap receivers.
//
// System dials the host network. Tests pass the fake in listen/fake so a
// unit test can deliver one datagram without binding a privileged port.
package listen

import (
	"net"
	"time"
)

// PacketConn reads datagrams.
type PacketConn interface {
	ReadFrom(p []byte) (int, net.Addr, error)
	Close() error
	LocalAddr() net.Addr
	SetReadDeadline(t time.Time) error
}

// Conn is one accepted stream.
type Conn interface {
	Read(p []byte) (int, error)
	Close() error
	RemoteAddr() net.Addr
	SetReadDeadline(t time.Time) error
}

// Listener accepts stream connections.
type Listener interface {
	Accept() (Conn, error)
	Close() error
	Addr() net.Addr
}

// Network opens listeners. The real implementation is System.
type Network interface {
	ListenPacket(network, address string) (PacketConn, error)
	Listen(network, address string) (Listener, error)
}

// System uses the Go net package.
type System struct{}

var _ Network = System{}

// ListenPacket opens a datagram socket.
func (System) ListenPacket(network, address string) (PacketConn, error) {
	return net.ListenPacket(network, address)
}

// Listen opens a stream socket.
func (System) Listen(network, address string) (Listener, error) {
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return stdListener{Listener: ln}, nil
}

type stdListener struct {
	net.Listener
}

func (s stdListener) Accept() (Conn, error) {
	c, err := s.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return c, nil
}
