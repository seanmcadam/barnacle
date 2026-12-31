// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"testing"
	"time"
)

func TestFakeDefaultsAndCloseTwice(t *testing.T) {
	n := New()
	n.QueuePacket("udp", ":514", Packet{Data: []byte("hi")})
	pc, err := n.ListenPacket("udp", ":514")
	if err != nil {
		t.Fatal(err)
	}
	if pc.LocalAddr() == nil || pc.LocalAddr().Network() == "" {
		t.Fatal("missing local address")
	}
	buf := make([]byte, 8)
	nread, from, err := pc.ReadFrom(buf)
	if err != nil || nread != 2 || from == nil {
		t.Fatalf("default from %v %v", from, err)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}

	stream := &Stream{Data: []byte("ok")}
	if stream.RemoteAddr() == nil || stream.RemoteAddr().String() == "" {
		t.Fatal("missing default remote")
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}

	ln, err := n.Listen("tcp", ":514")
	if err != nil {
		t.Fatal(err)
	}
	if ln.Addr() == nil {
		t.Fatal("missing listener address")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHoldWithoutDeadlineTimesOutOnClose(t *testing.T) {
	stream := &Stream{Hold: true}
	done := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(40 * time.Millisecond)
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("held read succeeded after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held read did not return")
	}
}

func TestPacketWaitWithoutDeadline(t *testing.T) {
	n := New()
	pc, err := n.ListenPacket("udp", ":514")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := pc.ReadFrom(make([]byte, 1))
		done <- err
	}()
	time.Sleep(40 * time.Millisecond)
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("packet read succeeded after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet read did not return")
	}
}

func TestSetReadDeadlineWakesHeldRead(t *testing.T) {
	stream := &Stream{Hold: true}
	done := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 1))
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		stream.mu.Lock()
		ready := stream.wake != nil
		stream.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("held read did not start")
		}
	}
	if err := stream.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := stream.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("held read ignored the deadline")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("held read did not return")
	}
}

func TestTimeoutErrorText(t *testing.T) {
	err := timeoutError{}
	if err.Error() == "" || !err.Timeout() {
		t.Fatalf("timeout error %v", err)
	}
	if addr("x").Network() != "fake" {
		t.Fatal("network")
	}
}
