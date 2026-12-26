// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package listen

import (
	"net"
	"testing"
	"time"
)

func TestSystemListenPacket(t *testing.T) {
	pc, err := System{}.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	if pc.LocalAddr() == nil {
		t.Fatal("missing local address")
	}
	if err := pc.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("read past the deadline succeeded")
	}
}

func TestSystemListenAccept(t *testing.T) {
	ln, err := System{}.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if ln.Addr() == nil {
		t.Fatal("missing listener address")
	}
	done := make(chan error, 1)
	go func() {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			done <- err
			return
		}
		_, err = conn.Write([]byte("hi"))
		_ = conn.Close()
		done <- err
	}()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accepted.Close() })
	if accepted.RemoteAddr() == nil {
		t.Fatal("missing remote address")
	}
	buf := make([]byte, 2)
	if _, err := accepted.Read(buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hi" {
		t.Fatalf("read %q", buf)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	if _, err := ln.Accept(); err == nil {
		t.Fatal("accept after close succeeded")
	}
}
