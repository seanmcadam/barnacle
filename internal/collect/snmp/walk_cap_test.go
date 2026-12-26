// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func TestWalkCap(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go serveWalkAgent(pc, MaxWalkRows+3)

	_, portText, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := (GoSNMP{}).Dial(ctx, Target{
		Address:   "127.0.0.1",
		Port:      uint16(port),
		Version:   "2c",
		Community: "public",
		Timeout:   time.Second,
		Retries:   0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	got, err := client.Walk(ctx, "1.3.6.1.4.1.4242")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != MaxWalkRows {
		t.Fatalf("walk returned %d rows, want %d", len(got), MaxWalkRows)
	}
}

func serveWalkAgent(pc net.PacketConn, rows int) {
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "public"}
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		req, err := dec.UnmarshalTrap(append([]byte(nil), buf[:n]...), false)
		if err != nil || req == nil || len(req.Variables) == 0 {
			continue
		}
		next := walkNextIndex(req.Variables[0].Name)
		pdu := gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView, Name: ".1.3.6.1.4.1.4243.0"}
		if next >= 1 && next <= rows {
			pdu = gosnmp.SnmpPDU{
				Name:  ".1.3.6.1.4.1.4242." + strconv.Itoa(next),
				Type:  gosnmp.Integer,
				Value: next,
			}
		}
		resp := &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			Community: req.Community,
			PDUType:   gosnmp.GetResponse,
			RequestID: req.RequestID,
			Error:     gosnmp.NoError,
			Variables: []gosnmp.SnmpPDU{pdu},
		}
		out, err := resp.MarshalMsg()
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(out, addr)
	}
}

func walkNextIndex(oid string) int {
	oid = strings.TrimPrefix(oid, ".")
	const root = "1.3.6.1.4.1.4242"
	if oid == root {
		return 1
	}
	rest, ok := strings.CutPrefix(oid, root+".")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 {
		return 0
	}
	return n + 1
}
