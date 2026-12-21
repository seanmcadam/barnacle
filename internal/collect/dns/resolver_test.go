// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerAddr(t *testing.T) {
	cases := []struct {
		in   string
		out  string
		fail bool
	}{
		{in: "192.0.2.53", out: "192.0.2.53:53"},
		{in: "192.0.2.53:5353", out: "192.0.2.53:5353"},
		{in: "[2001:db8::1]:53", out: "[2001:db8::1]:53"},
		{in: "dns.example", out: "dns.example:53"},
		{in: "", fail: true},
		{in: "192.0.2.53:0", fail: true},
		{in: "192.0.2.53:nope", fail: true},
	}
	for _, tc := range cases {
		got, err := serverAddr(tc.in)
		if tc.fail {
			if err == nil {
				t.Fatalf("%q accepted as %s", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.out {
			t.Fatalf("%q = %s %v", tc.in, got, err)
		}
	}
}

func TestQueryNetwork(t *testing.T) {
	cases := []struct {
		network string
		addr    string
		want    string
	}{
		{network: "udp", addr: "192.0.2.53:53", want: "udp4"},
		{network: "udp4", addr: "192.0.2.53:53", want: "udp4"},
		{network: "udp", addr: "dns.example:53", want: "udp4"},
		{network: "udp6", addr: "[2001:db8::1]:53", want: "udp6"},
		{network: "udp", addr: "[2001:db8::1]:53", want: "udp6"},
		{network: "tcp", addr: "192.0.2.53:53", want: "tcp4"},
		{network: "tcp4", addr: "192.0.2.53:53", want: "tcp4"},
		{network: "tcp", addr: "dns.example:53", want: "tcp4"},
		{network: "tcp", addr: "[2001:db8::1]:53", want: "tcp6"},
		{network: "tcp6", addr: "[2001:db8::1]:53", want: "tcp6"},
		{network: "TCP", addr: "192.0.2.53:53", want: "tcp4"},
		{network: "udp", addr: "not-a-host-port", want: "udp4"},
		{network: "tcp", addr: "not-a-host-port", want: "tcp4"},
	}
	for _, tc := range cases {
		if got := queryNetwork(tc.network, tc.addr); got != tc.want {
			t.Fatalf("queryNetwork(%q, %q) = %s, want %s", tc.network, tc.addr, got, tc.want)
		}
	}
}

func TestStdResolverDial(t *testing.T) {
	t.Run("udp ipv4", func(t *testing.T) {
		pc := listenUDP(t, "127.0.0.1:0")
		conn := dialStd(t, "udp", pc.LocalAddr().String())
		if _, ok := conn.(*net.UDPConn); !ok {
			t.Fatalf("udp dial returned %T", conn)
		}
		if conn.LocalAddr().Network() != "udp" {
			t.Fatalf("network %s", conn.LocalAddr().Network())
		}
	})
	t.Run("udp4 ipv4", func(t *testing.T) {
		pc := listenUDP(t, "127.0.0.1:0")
		conn := dialStd(t, "udp4", pc.LocalAddr().String())
		if _, ok := conn.(*net.UDPConn); !ok {
			t.Fatalf("udp4 dial returned %T", conn)
		}
	})
	t.Run("tcp ipv4", func(t *testing.T) {
		ln := listenTCP(t, "127.0.0.1:0")
		conn := dialStd(t, "tcp", ln.Addr().String())
		if _, ok := conn.(*net.TCPConn); !ok {
			t.Fatalf("tcp dial returned %T", conn)
		}
		if conn.LocalAddr().Network() != "tcp" {
			t.Fatalf("network %s", conn.LocalAddr().Network())
		}
	})
	t.Run("tcp4 ipv4", func(t *testing.T) {
		ln := listenTCP(t, "127.0.0.1:0")
		conn := dialStd(t, "tcp4", ln.Addr().String())
		if _, ok := conn.(*net.TCPConn); !ok {
			t.Fatalf("tcp4 dial returned %T", conn)
		}
	})
	if !ipv6Loopback() {
		t.Log("skipping ipv6 dial cases: no ::1")
		return
	}
	t.Run("udp ipv6", func(t *testing.T) {
		pc := listenUDP(t, "[::1]:0")
		conn := dialStd(t, "udp", pc.LocalAddr().String())
		if _, ok := conn.(*net.UDPConn); !ok {
			t.Fatalf("udp6 dial returned %T", conn)
		}
		if ip := addrIP(t, conn.RemoteAddr()); ip.To4() != nil {
			t.Fatalf("ipv6 udp remote %s", conn.RemoteAddr())
		}
	})
	t.Run("udp6 ipv6", func(t *testing.T) {
		pc := listenUDP(t, "[::1]:0")
		conn := dialStd(t, "udp6", pc.LocalAddr().String())
		if _, ok := conn.(*net.UDPConn); !ok {
			t.Fatalf("udp6 dial returned %T", conn)
		}
	})
	t.Run("tcp ipv6", func(t *testing.T) {
		ln := listenTCP(t, "[::1]:0")
		conn := dialStd(t, "tcp", ln.Addr().String())
		if _, ok := conn.(*net.TCPConn); !ok {
			t.Fatalf("tcp6 dial returned %T", conn)
		}
		if ip := addrIP(t, conn.RemoteAddr()); ip.To4() != nil {
			t.Fatalf("ipv6 tcp remote %s", conn.RemoteAddr())
		}
	})
	t.Run("tcp6 ipv6", func(t *testing.T) {
		ln := listenTCP(t, "[::1]:0")
		conn := dialStd(t, "tcp6", ln.Addr().String())
		if _, ok := conn.(*net.TCPConn); !ok {
			t.Fatalf("tcp6 dial returned %T", conn)
		}
	})
}

func TestStdResolverTCPFallback(t *testing.T) {
	server := startTruncatingDNS(t, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	answer, err := stdResolver{}.Resolve(ctx, Query{
		Server: server.addr,
		Name:   "large.example",
		Type:   TypeA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if answer.NXDOMAIN || len(answer.Values) != 1 || answer.Values[0] != "192.0.2.80" {
		t.Fatalf("answer = %+v", answer)
	}
	if server.udpQueries.Load() < 1 {
		t.Fatal("resolver did not query UDP")
	}
	if server.tcpQueries.Load() < 1 {
		t.Fatal("truncated UDP reply did not fall back to TCP")
	}
}

func TestNotFound(t *testing.T) {
	answer, err := notFound(&net.DNSError{IsNotFound: true})
	if err != nil || !answer.NXDOMAIN {
		t.Fatalf("nxdomain = %+v %v", answer, err)
	}
	if _, err := notFound(errors.New("timeout")); err == nil {
		t.Fatal("transport error became NXDOMAIN")
	}
}

func dialStd(t *testing.T, network, address string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	conn, err := stdResolver{}.Dial(ctx, network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func listenUDP(t *testing.T, addr string) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func listenTCP(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return ln
}

func ipv6Loopback() bool {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func addrIP(t *testing.T, addr net.Addr) net.IP {
	t.Helper()
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		t.Fatalf("address %s", addr)
	}
	return ip
}

type truncatingDNS struct {
	addr       string
	udpQueries atomic.Int32
	tcpQueries atomic.Int32
}

func startTruncatingDNS(t *testing.T, addr string) *truncatingDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	server := &truncatingDNS{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1500)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			server.udpQueries.Add(1)
			reply, err := dnsReply(buf[:n], true, nil)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(reply, peer)
		}
	}()
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveDNSTCP(conn, server)
		}
	}()
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
		wg.Wait()
	})
	return server
}

func serveDNSTCP(conn net.Conn, server *truncatingDNS) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 || n > 4096 {
		return
	}
	query := make([]byte, n)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	server.tcpQueries.Add(1)
	reply, err := dnsReply(query, false, net.ParseIP("192.0.2.80").To4())
	if err != nil {
		return
	}
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], uint16(len(reply)))
	_, _ = conn.Write(append(out[:], reply...))
}

func dnsReply(query []byte, truncated bool, ipv4 net.IP) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("short query")
	}
	question, err := dnsQuestion(query[12:])
	if err != nil {
		return nil, err
	}
	reply := make([]byte, 12, 12+len(question)+16)
	copy(reply[:2], query[:2])
	flags := uint16(0x8180)
	if truncated {
		flags |= 0x0200
	}
	binary.BigEndian.PutUint16(reply[2:4], flags)
	binary.BigEndian.PutUint16(reply[4:6], 1)
	if !truncated && ipv4 != nil {
		binary.BigEndian.PutUint16(reply[6:8], 1)
	}
	reply = append(reply, question...)
	if truncated || ipv4 == nil {
		return reply, nil
	}
	reply = append(reply, 0xc0, 0x0c)
	reply = append(reply, 0x00, 0x01, 0x00, 0x01)
	reply = append(reply, 0x00, 0x00, 0x00, 0x3c)
	reply = append(reply, 0x00, 0x04)
	reply = append(reply, ipv4...)
	return reply, nil
}

func dnsQuestion(msg []byte) ([]byte, error) {
	offset := 0
	for {
		if offset >= len(msg) {
			return nil, errors.New("truncated question")
		}
		n := int(msg[offset])
		offset++
		if n == 0 {
			break
		}
		if n > 63 || offset+n > len(msg) {
			return nil, errors.New("bad label")
		}
		offset += n
	}
	if offset+4 > len(msg) {
		return nil, errors.New("truncated type")
	}
	return msg[:offset+4], nil
}
