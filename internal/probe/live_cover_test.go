// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

func TestLiveTCPOpenAndBanner(t *testing.T) {
	live := probe.Live{}
	ctx := context.Background()

	t.Run("open port and ssh banner", func(t *testing.T) {
		host, port := serveTCP(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6 test\r\nextra"))
		})
		open, err := live.TCPOpen(ctx, host, port)
		if err != nil || !open {
			t.Fatalf("open=%v err=%v", open, err)
		}
		banner, err := live.Banner(ctx, host, port)
		if err != nil || banner != "SSH-2.0-OpenSSH_9.6 test" {
			t.Fatalf("banner %q %v", banner, err)
		}
	})

	t.Run("refused port", func(t *testing.T) {
		host, port := closedTCP(t)
		open, err := live.TCPOpen(ctx, host, port)
		if err != nil || open {
			t.Fatalf("refused open=%v err=%v", open, err)
		}
		if _, err := live.Banner(ctx, host, port); err == nil {
			t.Fatal("refused banner succeeded")
		}
	})

	t.Run("empty banner", func(t *testing.T) {
		host, port := serveTCP(t, func(conn net.Conn) {
			_ = conn.Close()
		})
		if _, err := live.Banner(ctx, host, port); err == nil {
			t.Fatal("empty banner succeeded")
		}
	})

	t.Run("partial banner", func(t *testing.T) {
		host, port := serveTCP(t, func(conn net.Conn) {
			_, _ = conn.Write([]byte("SSH-2.0-partial"))
		})
		banner, err := live.Banner(ctx, host, port)
		if err != nil || banner != "SSH-2.0-partial" {
			t.Fatalf("partial %q %v", banner, err)
		}
	})

	t.Run("banner timeout", func(t *testing.T) {
		hold := make(chan struct{})
		t.Cleanup(func() { close(hold) })
		host, port := serveTCP(t, func(conn net.Conn) {
			<-hold
		})
		deadline, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		if _, err := live.Banner(deadline, host, port); err == nil {
			t.Fatal("held banner succeeded")
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		host, port := serveTCP(t, func(conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		})
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		open, err := live.TCPOpen(canceled, host, port)
		if err != nil || open {
			t.Fatalf("canceled open=%v err=%v", open, err)
		}
		if _, err := live.Banner(canceled, host, port); err == nil {
			t.Fatal("canceled banner succeeded")
		}
	})
}

func TestLiveHTTPAndReverse(t *testing.T) {
	live := probe.Live{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "lab")
		_, _ = w.Write([]byte("<html><title> Lab UI </title></html>"))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/later", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	got, err := live.HTTP(context.Background(), srv.URL+"/")
	if err != nil || got.Status != 200 || got.Server != "lab" || got.Title != "Lab UI" {
		t.Fatalf("http %+v %v", got, err)
	}
	redir, err := live.HTTP(context.Background(), srv.URL+"/redirect")
	if err != nil || redir.Status != http.StatusFound {
		t.Fatalf("redirect %+v %v", redir, err)
	}
	if _, err := live.HTTP(context.Background(), "://bad"); err == nil {
		t.Fatal("bad url succeeded")
	}
	if _, err := live.HTTP(context.Background(), "http://127.0.0.1:1/"); err == nil {
		t.Fatal("refused http succeeded")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	t.Cleanup(tlsSrv.Close)
	tlsFacts, err := live.HTTP(context.Background(), tlsSrv.URL)
	if err != nil || tlsFacts.Status != 200 || !tlsFacts.CertOK {
		t.Fatalf("tls %+v %v", tlsFacts, err)
	}

	name, err := live.Reverse(context.Background(), "router.example")
	if err != nil || name != "router.example" {
		t.Fatalf("hostname reverse %q %v", name, err)
	}
	if _, err := live.Reverse(context.Background(), "192.0.2.1"); err == nil {
		// A lab resolver may answer. Either outcome still exercises LookupAddr.
		t.Log("documentation address reverse answered")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := live.Reverse(canceled, "192.0.2.1"); err == nil {
		t.Fatal("canceled reverse succeeded")
	}
}

func TestLivePingDNSAndUDP(t *testing.T) {
	ctx := context.Background()
	pinger := &canned.Pinger{Output: []byte("192.0.2.10 : 1.25\n")}
	live := probe.Live{Pinger: pinger}
	burst, err := live.Ping(ctx, "192.0.2.10")
	if err != nil || !burst.Reachable || burst.Avg != 1.25 {
		t.Fatalf("ping %+v %v", burst, err)
	}

	other := probe.Live{Pinger: &canned.Pinger{Output: []byte("192.0.2.11 : 2.00\n192.0.2.12 : 3.00\n")}}
	miss, err := other.Ping(ctx, "192.0.2.10")
	if err != nil || miss.Reachable || miss.Target != "" {
		t.Fatalf("unmatched bursts %+v %v", miss, err)
	}

	bad := probe.Live{Pinger: &canned.Pinger{Output: []byte("192.0.2.10 : nope\n")}}
	if _, err := bad.Ping(ctx, "192.0.2.10"); err == nil {
		t.Fatal("bad fping parsed")
	}
	fail := probe.Live{Pinger: &canned.Pinger{Err: errors.New("fping missing")}}
	if _, err := fail.Ping(ctx, "192.0.2.10"); err == nil {
		t.Fatal("ping error lost")
	}
	if _, err := (probe.Live{}).Ping(ctx, "192.0.2.10"); err == nil {
		t.Log("default pinger answered")
	}

	port, stop := serveDNS(t, dnsNXDOMAIN)
	defer stop()
	dnsLive := probe.Live{DNSPort: port}
	ok, err := dnsLive.DNS(ctx, "127.0.0.1")
	if err != nil || !ok {
		t.Fatalf("nxdomain ok=%v err=%v", ok, err)
	}
	open, err := dnsLive.UDPOpen(ctx, "127.0.0.1", 53, config.Config{})
	if err != nil || !open {
		t.Fatalf("udp dns open=%v err=%v", open, err)
	}

	answerPort, stopAnswer := serveDNS(t, dnsAnswer)
	defer stopAnswer()
	answered, err := probe.Live{DNSPort: answerPort}.DNS(ctx, "127.0.0.1")
	if err != nil || !answered {
		t.Fatalf("answer ok=%v err=%v", answered, err)
	}

	silent, stopSilent := serveDNS(t, dnsSilent)
	defer stopSilent()
	deadline, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if ok, err := (probe.Live{DNSPort: silent}).DNS(deadline, "127.0.0.1"); err == nil || ok {
		t.Fatalf("silent dns ok=%v err=%v", ok, err)
	}
	closed, err := probe.Live{DNSPort: silent}.UDPOpen(ctx, "127.0.0.1", 53, config.Config{})
	if err != nil || closed {
		t.Fatalf("silent udp open=%v err=%v", closed, err)
	}

	unknown, err := dnsLive.UDPOpen(ctx, "127.0.0.1", 99, config.Config{})
	if err != nil || unknown {
		t.Fatalf("unknown udp open=%v err=%v", unknown, err)
	}

	snmpLive := probe.Live{Dialer: &agentDialer{acceptCommunity: "public", ifName: []string{"eth0"}}}
	snmpOpen, err := snmpLive.UDPOpen(ctx, "192.0.2.1", 161, config.Config{})
	if err != nil || !snmpOpen {
		t.Fatalf("udp snmp open=%v err=%v", snmpOpen, err)
	}
	snmpClosed, err := probe.Live{Dialer: &agentDialer{}}.UDPOpen(ctx, "192.0.2.1", 161, config.Config{})
	if err != nil || snmpClosed {
		t.Fatalf("rejected snmp open=%v err=%v", snmpClosed, err)
	}
}

func TestLiveSNMPGetCountersAndStarlink(t *testing.T) {
	ctx := context.Background()
	d := &getDialer{values: map[string]snmp.Var{
		"1.3.6.1.2.1.1.3.0": {OID: "1.3.6.1.2.1.1.3.0", Uint: 99, OK: true},
	}}
	live := probe.Live{Dialer: d}
	got, err := live.SNMPGet(ctx, "192.0.2.1", 161, probe.SNMPFacts{Community: "public"}, []string{"1.3.6.1.2.1.1.3.0"})
	if err != nil || len(got) != 1 || got[0].Uint != 99 {
		t.Fatalf("get %+v %v", got, err)
	}
	def, err := live.SNMPGet(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, []string{"1.3.6.1.2.1.1.3.0"})
	if err != nil || len(def) != 1 {
		t.Fatalf("default version get %+v %v", def, err)
	}

	counters, err := live.SNMPCounters(ctx, "192.0.2.1", 161, probe.SNMPFacts{Community: "public", Version: config.SNMPV2c}, []snmp.Iface{{Name: "eth0", Index: 1}})
	if err != nil || len(counters) != 1 || counters[0].InOctets != 10 {
		t.Fatalf("counters %+v %v", counters, err)
	}

	if _, err := live.SNMPGet(ctx, "192.0.2.1", 161, probe.SNMPFacts{Community: "nope"}, []string{"1.3.6.1.2.1.1.3.0"}); err == nil {
		t.Fatal("rejected get succeeded")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := live.SNMP(canceled, "192.0.2.1", 161, config.Config{}); err == nil {
		t.Fatal("canceled snmp succeeded")
	}

	addr := stubGRPC(t)
	ok, err := live.Starlink(ctx, addr)
	if err != nil || !ok {
		t.Fatalf("starlink ok=%v err=%v", ok, err)
	}
	if _, err := live.StarlinkStatus(ctx, "127.0.0.1:1"); err == nil {
		t.Fatal("missing dish status succeeded")
	}

	refused, port := closedTCP(t)
	if ok, err := probe.DialStarlink(ctx, net.JoinHostPort(refused, strconv.Itoa(port))); err == nil || ok {
		t.Fatalf("refused starlink ok=%v err=%v", ok, err)
	}
	canceled, cancel = context.WithCancel(ctx)
	cancel()
	if ok, err := probe.DialStarlink(canceled, addr); err == nil || ok {
		t.Fatalf("canceled starlink ok=%v err=%v", ok, err)
	}

	host, badPort := serveTCP(t, func(conn net.Conn) {
		buf := make([]byte, 24)
		_, _ = io.ReadFull(conn, buf)
		_, _ = conn.Write([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0})
	})
	if ok, err := probe.DialStarlink(ctx, net.JoinHostPort(host, strconv.Itoa(badPort))); err == nil || ok {
		t.Fatalf("wrong frame ok=%v err=%v", ok, err)
	}
	shortHost, shortPort := serveTCP(t, func(conn net.Conn) {
		_ = conn.Close()
	})
	if ok, err := probe.DialStarlink(ctx, net.JoinHostPort(shortHost, strconv.Itoa(shortPort))); err == nil || ok {
		t.Fatalf("short frame ok=%v err=%v", ok, err)
	}
}

func TestLiveSNMPWalkCapAndCreds(t *testing.T) {
	names := make([]string, 70)
	for i := range names {
		names[i] = "eth" + strconv.Itoa(i+1)
	}
	facts, err := probe.Live{Dialer: &agentDialer{acceptCommunity: "public", ifName: names}}.SNMP(context.Background(), "192.0.2.1", 161, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Interfaces) != 64 || len(facts.Indexes) != 64 {
		t.Fatalf("capped interfaces=%d indexes=%d", len(facts.Interfaces), len(facts.Indexes))
	}

	d := &agentDialer{}
	cfg := config.Config{
		Targets: []config.Target{
			{Name: "plain", Address: "192.0.2.8"},
			{Name: "v3", Address: "192.0.2.1", SNMP: &config.SNMP{Version: config.SNMPV3, User: "alice"}},
			{Name: "dup", Address: "192.0.2.9", SNMP: &config.SNMP{Community: "public"}},
			{Name: "dup2", Address: "192.0.2.10", SNMP: &config.SNMP{Community: "public"}},
		},
		Traps: config.Traps{Community: "trap-public"},
	}
	if _, err := (probe.Live{Dialer: d}).SNMP(context.Background(), "192.0.2.1", 161, cfg); err == nil {
		t.Fatal("expected reject")
	}
	got := credLabels(d.snapshot())
	if len(got) < 2 || got[0] != "2c/public" {
		t.Fatalf("creds %v", got)
	}

	emptyVersion, err := probe.Live{Dialer: &agentDialer{acceptCommunity: "public"}}.SNMP(context.Background(), "192.0.2.1", 161, config.Config{
		Targets: []config.Target{{Address: "192.0.2.1", SNMP: &config.SNMP{Community: "public"}}},
	})
	if err != nil || emptyVersion.Community != "public" {
		t.Fatalf("empty version %+v %v", emptyVersion, err)
	}
}

func serveTCP(t *testing.T, handle func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go handle(conn)
		}
	}()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return host, n
}

func closedTCP(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return host, n
}

type dnsMode int

const (
	dnsNXDOMAIN dnsMode = iota
	dnsAnswer
	dnsSilent
)

func serveDNS(t *testing.T, mode dnsMode) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if mode == dnsSilent {
				continue
			}
			resp := dnsReply(buf[:n], mode)
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return n, func() {
		_ = pc.Close()
		select {
		case <-done:
		default:
			close(done)
		}
	}
}

func dnsReply(req []byte, mode dnsMode) []byte {
	if len(req) < 12 {
		return nil
	}
	resp := append([]byte(nil), req...)
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	if mode == dnsNXDOMAIN {
		resp[3] = 0x83
		return resp
	}
	binary.BigEndian.PutUint16(resp[6:8], 1)
	// name pointer to question, type A, class IN, TTL 60, IPv4 192.0.2.10
	resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 10)
	return resp
}

type getDialer struct {
	values map[string]snmp.Var
}

func (d *getDialer) Dial(ctx context.Context, target snmp.Target) (snmp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if target.Community != "" && target.Community != "public" {
		return nil, errors.New("snmp: rejected")
	}
	return &getClient{values: d.values}, nil
}

type getClient struct {
	values map[string]snmp.Var
}

func (c *getClient) Close() error { return nil }

func (c *getClient) Walk(context.Context, string) ([]snmp.Var, error) { return nil, nil }

func (c *getClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		oid = strings.TrimPrefix(oid, ".")
		if v, ok := c.values[oid]; ok {
			out[i] = v
			continue
		}
		switch {
		case strings.HasPrefix(oid, snmp.OIDIfHCInOctets+"."):
			out[i] = snmp.Var{OID: oid, Uint: 10, OK: true}
		case strings.HasPrefix(oid, snmp.OIDIfHCOutOctets+"."):
			out[i] = snmp.Var{OID: oid, Uint: 20, OK: true}
		default:
			out[i] = snmp.Var{OID: oid}
		}
	}
	return out, nil
}
