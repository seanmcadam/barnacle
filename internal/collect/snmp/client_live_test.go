// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func TestDialCanceledAndConnectError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (GoSNMP{}).Dial(ctx, Target{Address: "127.0.0.1", Version: "2c"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled dial = %v", err)
	}

	live, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, err := (GoSNMP{}).Dial(live, Target{Address: "not a host", Version: "2c", Community: "public", Timeout: 50 * time.Millisecond}); err == nil {
		t.Fatal("dial of an unresolvable host succeeded")
	}
	if _, err := (GoSNMP{}).Dial(live, Target{Address: "127.0.0.1", Version: "3", User: "monitor", PrivProtocol: "AES", PrivPass: "privpass123"}); err == nil {
		t.Fatal("priv without auth dial succeeded")
	}
}

func TestDialV3Matrix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cases := []Target{
		{Address: "127.0.0.1", Version: "3", User: "monitor"},
		{Address: "127.0.0.1", Version: "3", User: "monitor", AuthProtocol: "MD5", AuthPass: "authpass123"},
		{Address: "127.0.0.1", Version: "3", User: "monitor", AuthProtocol: "SHA", AuthPass: "authpass123"},
		{Address: "127.0.0.1", Version: "3", User: "monitor", AuthProtocol: "SHA256", AuthPass: "authpass123"},
		{Address: "127.0.0.1", Version: "3", User: "monitor", AuthProtocol: "MD5", AuthPass: "authpass123", PrivProtocol: "DES", PrivPass: "privpass123"},
		{Address: "127.0.0.1", Version: "3", User: "monitor", AuthProtocol: "SHA", AuthPass: "authpass123", PrivProtocol: "AES", PrivPass: "privpass123"},
		{Address: "127.0.0.1", Version: "3", User: "monitor", AuthProtocol: "SHA256", AuthPass: "authpass123", PrivProtocol: "AES", PrivPass: "privpass123"},
		{Address: "127.0.0.1", Version: "", Community: "public"},
	}
	for _, target := range cases {
		client, err := (GoSNMP{}).Dial(ctx, target)
		if err != nil {
			t.Fatalf("%+v: %v", target, err)
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClientGetWalkAgainstAgent(t *testing.T) {
	agent := startSNMPAgent(t, agentConfig{})
	client := dialAgent(t, agent)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	got, err := client.Get(ctx, []string{"1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].OK || got[0].Uint != 1000 || !got[1].OK || !got[1].IsText || got[1].Text != "barnacle" {
		t.Fatalf("get = %+v", got)
	}

	empty, err := client.Get(ctx, nil)
	if err != nil || empty != nil {
		t.Fatalf("empty get = %+v err=%v", empty, err)
	}

	oids := make([]string, gosnmp.MaxOids+1)
	for i := range oids {
		oids[i] = "1.3.6.1.4.1.4242." + strconv.Itoa(i+1)
	}
	batch, err := client.Get(ctx, oids)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != len(oids) {
		t.Fatalf("batched get = %d, want %d", len(batch), len(oids))
	}

	walked, err := client.Walk(ctx, "1.3.6.1.4.1.4242")
	if err != nil {
		t.Fatal(err)
	}
	if len(walked) != 3 {
		t.Fatalf("walk = %+v", walked)
	}
}

func TestClientGetErrors(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		client := dialPort(t, packetPort(t, pc), 40*time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := client.Get(ctx, []string{"1.3.6.1.2.1.1.3.0"}); err == nil {
			t.Fatal("silent agent answered")
		}
		if _, err := client.Walk(ctx, "1.3.6.1.4.1.4242"); err == nil {
			t.Fatal("silent walk succeeded")
		}
	})

	t.Run("oid count mismatch", func(t *testing.T) {
		agent := startSNMPAgent(t, agentConfig{shortGet: true})
		client := dialAgent(t, agent)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := client.Get(ctx, []string{"1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.1.0"}); err == nil || !strings.Contains(err.Error(), "values for") {
			t.Fatalf("mismatch err = %v", err)
		}
	})

	t.Run("empty response", func(t *testing.T) {
		agent := startSNMPAgent(t, agentConfig{})
		client := dialAgent(t, agent)
		prev := getOIDs
		getOIDs = func(*gosnmp.GoSNMP, []string) (*gosnmp.SnmpPacket, error) {
			return nil, nil
		}
		t.Cleanup(func() { getOIDs = prev })
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := client.Get(ctx, []string{"1.3.6.1.2.1.1.3.0"}); err == nil || !strings.Contains(err.Error(), "empty response") {
			t.Fatalf("empty response err = %v", err)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		agent := startSNMPAgent(t, agentConfig{})
		client := dialAgent(t, agent)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := client.Get(ctx, []string{"1.3.6.1.2.1.1.3.0"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled get = %v", err)
		}
		if _, err := client.Walk(ctx, "1.3.6.1.4.1.4242"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled walk = %v", err)
		}
	})
}

func TestWalkCanceledDuringWalk(t *testing.T) {
	started := make(chan struct{})
	hold := make(chan struct{})
	agent := startSNMPAgent(t, agentConfig{walkStart: started, walkHold: hold})
	client := dialAgent(t, agent)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Walk(ctx, "1.3.6.1.4.1.4242")
		errCh <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("walk did not start")
	}
	cancel()
	close(hold)
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("canceled walk succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled walk did not return")
	}
}

func TestCloseWithoutConn(t *testing.T) {
	if err := (&goClient{}).Close(); err != nil {
		t.Fatal(err)
	}
	if err := (&goClient{g: &gosnmp.GoSNMP{}}).Close(); err != nil {
		t.Fatal(err)
	}
}

type agentConfig struct {
	shortGet  bool
	walkStart chan struct{}
	walkHold  <-chan struct{}
}

type snmpAgent struct {
	port uint16
}

func startSNMPAgent(t *testing.T, cfg agentConfig) snmpAgent {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go serveSNMPAgent(pc, cfg)
	return snmpAgent{port: packetPort(t, pc)}
}

func packetPort(t *testing.T, pc net.PacketConn) uint16 {
	t.Helper()
	_, portText, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(port)
}

func dialAgent(t *testing.T, agent snmpAgent) Client {
	t.Helper()
	return dialPort(t, agent.port, time.Second)
}

func dialPort(t *testing.T, port uint16, timeout time.Duration) Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	t.Cleanup(cancel)
	client, err := (GoSNMP{}).Dial(ctx, Target{
		Address:   "127.0.0.1",
		Port:      port,
		Version:   "2c",
		Community: "public",
		Timeout:   timeout,
		Retries:   0,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func serveSNMPAgent(pc net.PacketConn, cfg agentConfig) {
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "public"}
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := dec.UnmarshalTrap(append([]byte(nil), buf[:n]...), false)
		if err != nil || req == nil {
			continue
		}
		var vars []gosnmp.SnmpPDU
		switch req.PDUType {
		case gosnmp.GetRequest:
			vars = answerGet(req.Variables, cfg.shortGet)
		case gosnmp.GetNextRequest:
			if cfg.walkStart != nil {
				select {
				case <-cfg.walkStart:
				default:
					close(cfg.walkStart)
				}
			}
			if cfg.walkHold != nil {
				<-cfg.walkHold
			}
			vars = []gosnmp.SnmpPDU{answerWalk(req.Variables)}
		default:
			continue
		}
		resp := &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			Community: req.Community,
			PDUType:   gosnmp.GetResponse,
			RequestID: req.RequestID,
			Error:     gosnmp.NoError,
			Variables: vars,
		}
		out, err := resp.MarshalMsg()
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(out, addr)
	}
}

func answerGet(req []gosnmp.SnmpPDU, short bool) []gosnmp.SnmpPDU {
	if short && len(req) > 0 {
		req = req[:len(req)-1]
	}
	out := make([]gosnmp.SnmpPDU, 0, len(req))
	for _, pdu := range req {
		out = append(out, valueForOID(pdu.Name))
	}
	return out
}

func valueForOID(oid string) gosnmp.SnmpPDU {
	name := strings.TrimPrefix(oid, ".")
	switch name {
	case "1.3.6.1.2.1.1.3.0":
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.TimeTicks, Value: uint32(1000)}
	case "1.3.6.1.2.1.1.1.0":
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: "barnacle"}
	default:
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: 1}
	}
}

func answerWalk(req []gosnmp.SnmpPDU) gosnmp.SnmpPDU {
	if len(req) == 0 {
		return gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView, Name: ".1.3.6.1.4.1.4243.0"}
	}
	next := walkNextIndex(req[0].Name)
	if next >= 1 && next <= 3 {
		return gosnmp.SnmpPDU{
			Name:  ".1.3.6.1.4.1.4242." + strconv.Itoa(next),
			Type:  gosnmp.Integer,
			Value: next,
		}
	}
	return gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView, Name: ".1.3.6.1.4.1.4243.0"}
}
