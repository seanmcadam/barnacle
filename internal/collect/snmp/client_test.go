// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

func TestFromPDU(t *testing.T) {
	cases := []struct {
		name string
		pdu  gosnmp.SnmpPDU
		ok   bool
		text bool
		uint uint64
		oid  string
	}{
		{name: "counter64", pdu: gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.31.1.1.1.6.1", Type: gosnmp.Counter64, Value: uint64(9)}, ok: true, uint: 9, oid: "1.3.6.1.2.1.31.1.1.1.6.1"},
		{name: "counter32", pdu: gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.Counter32, Value: uint(4)}, ok: true, uint: 4, oid: "1.2.3"},
		{name: "string", pdu: gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.OctetString, Value: "lo"}, ok: true, text: true, oid: "1.2.3"},
		{name: "bytes", pdu: gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.OctetString, Value: []byte("eth0")}, ok: true, text: true, oid: "1.2.3"},
		{name: "object identifier", pdu: gosnmp.SnmpPDU{Name: "1.3.6.1.2.1.1.2.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.8072.3.2.10"}, ok: true, text: true, oid: "1.3.6.1.2.1.1.2.0"},
		{name: "missing", pdu: gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.NoSuchInstance, Value: nil}, oid: "1.2.3"},
		{name: "big", pdu: gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.Counter64, Value: new(big.Int).SetUint64(99)}, ok: true, uint: 99, oid: "1.2.3"},
		{name: "negative", pdu: gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.Integer, Value: int(-1)}, oid: "1.2.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := fromPDU(tc.pdu)
			if got.OK != tc.ok || got.IsText != tc.text || got.Uint != tc.uint || got.OID != tc.oid {
				t.Fatalf("got %+v", got)
			}
			if tc.text && got.Text == "" {
				t.Fatal("empty text")
			}
			if tc.name == "object identifier" && got.Text != "1.3.6.1.4.1.8072.3.2.10" {
				t.Fatalf("object identifier %q", got.Text)
			}
		})
	}
}

func TestDialRejectsVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := (GoSNMP{}).Dial(ctx, Target{Address: "127.0.0.1", Version: "1"}); err == nil {
		t.Fatal("version 1 was accepted")
	}
}

func TestApplyV3(t *testing.T) {
	g := &gosnmp.GoSNMP{}
	if err := applyV3(g, Target{User: "monitor"}); err != nil {
		t.Fatal(err)
	}
	if g.Version != gosnmp.Version3 || g.MsgFlags != gosnmp.NoAuthNoPriv {
		t.Fatalf("noauth = %+v flags %v", g.SecurityParameters, g.MsgFlags)
	}
	if err := applyV3(g, Target{User: "monitor", AuthProtocol: "SHA", AuthPass: "authpass", PrivProtocol: "AES", PrivPass: "privpass"}); err != nil {
		t.Fatal(err)
	}
	if g.MsgFlags != gosnmp.AuthPriv {
		t.Fatalf("authpriv flags %v", g.MsgFlags)
	}
	if err := applyV3(g, Target{User: "monitor", AuthProtocol: "nope"}); err == nil {
		t.Fatal("unknown auth protocol accepted")
	}
	if err := applyV3(g, Target{User: "monitor", AuthProtocol: "SHA", PrivProtocol: "nope"}); err == nil {
		t.Fatal("unknown priv protocol accepted")
	}
}
