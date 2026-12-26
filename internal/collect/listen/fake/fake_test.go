// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestPacketConnDeadline(t *testing.T) {
	n := New()
	n.QueuePacket("udp", ":514", Packet{Data: []byte("hi"), From: addr("192.0.2.10:9")})
	pc, err := n.ListenPacket("udp", ":514")
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Listened(); len(got) != 1 || got[0] != "udp :514" {
		t.Fatalf("listened %v", got)
	}
	buf := make([]byte, 8)
	nread, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:nread]) != "hi" || from.String() != "192.0.2.10:9" {
		t.Fatalf("read %q from %v err %v", buf[:nread], from, err)
	}
	if err := pc.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("empty queue ignored the deadline")
	} else if te, ok := err.(interface{ Timeout() bool }); !ok || !te.Timeout() {
		t.Fatalf("deadline error %v", err)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pc.ReadFrom(buf); err != net.ErrClosed {
		t.Fatalf("closed read %v", err)
	}
}

func TestStreamChunkAndHold(t *testing.T) {
	n := New()
	stream := &Stream{Data: []byte("abcdef"), Chunk: 3, Hold: true, Remote: addr("peer")}
	n.QueueStream("tcp", ":514", stream)
	ln, err := n.Listen("tcp", ":514")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if conn.RemoteAddr().String() != "peer" {
		t.Fatalf("remote %s", conn.RemoteAddr())
	}
	buf := make([]byte, 8)
	nread, err := conn.Read(buf)
	if err != nil || string(buf[:nread]) != "abc" {
		t.Fatalf("first chunk %q %v", buf[:nread], err)
	}
	nread, err = conn.Read(buf)
	if err != nil || string(buf[:nread]) != "def" {
		t.Fatalf("second chunk %q %v", buf[:nread], err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("held read ignored the deadline")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if !stream.Closed() {
		t.Fatal("stream was not closed")
	}
	if _, err := conn.Read(buf); err != net.ErrClosed {
		t.Fatalf("closed stream read %v", err)
	}
	_ = ln.Close()
	if _, err := ln.Accept(); err != net.ErrClosed {
		t.Fatalf("accept after close %v", err)
	}
}

func TestStreamEOFWithoutHold(t *testing.T) {
	stream := &Stream{Data: []byte("ok")}
	buf := make([]byte, 8)
	nread, err := stream.Read(buf)
	if err != nil || string(buf[:nread]) != "ok" {
		t.Fatalf("read %q %v", buf[:nread], err)
	}
	if _, err := stream.Read(buf); err != io.EOF {
		t.Fatalf("eof %v", err)
	}
}
