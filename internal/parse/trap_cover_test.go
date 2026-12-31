// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestTrapV3AuthPrivMatrix(t *testing.T) {
	engine := string([]byte{0x80, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04})
	cases := []Security{
		{User: "barnacle", EngineID: engine},
		{User: "barnacle", AuthProtocol: "MD5", AuthPass: "authpass123", EngineID: engine},
		{User: "barnacle", AuthProtocol: "SHA", AuthPass: "authpass123", EngineID: engine},
		{User: "barnacle", AuthProtocol: "SHA256", AuthPass: "authpass123", EngineID: engine},
		{User: "barnacle", AuthProtocol: "MD5", AuthPass: "authpass123", PrivProtocol: "DES", PrivPass: "privpass123", EngineID: engine},
		{User: "barnacle", AuthProtocol: "SHA", AuthPass: "authpass123", PrivProtocol: "AES", PrivPass: "privpass123", EngineID: engine},
		{User: "barnacle", AuthProtocol: "SHA256", AuthPass: "authpass123", PrivProtocol: "AES", PrivPass: "privpass123", EngineID: engine},
		{User: "barnacle", AuthProtocol: "SHA256", AuthPass: "authpass123", PrivProtocol: "DES", PrivPass: "privpass123", EngineID: engine},
	}
	for _, sec := range cases {
		raw := mustAuthV3(t, sec)
		got, err := ParseTrap(raw, sec)
		if err != nil {
			t.Fatalf("%+v: %v", sec, err)
		}
		if got.Version != 3 || got.Name != "linkUp" || got.OID != OIDLinkUp {
			t.Fatalf("%+v decoded %+v", sec, got)
		}
		if _, err := ParseTrap(raw[:len(raw)/2], sec); err == nil {
			t.Fatalf("%+v accepted a truncated packet", sec)
		}
	}
}

func TestTrapV3CredentialErrors(t *testing.T) {
	rawNoAuth := mustV3(t, Security{User: "barnacle"})
	if _, err := ParseTrap(rawNoAuth, Security{User: "barnacle", AuthProtocol: "nope"}); err == nil {
		t.Fatal("unknown auth accepted")
	}
	if _, err := (Security{User: "barnacle", AuthProtocol: "SHA", PrivProtocol: "nope"}).goSNMP(); err == nil {
		t.Fatal("unknown priv accepted")
	}
	if _, err := (Security{User: "barnacle", PrivProtocol: "AES", PrivPass: "privpass123"}).goSNMP(); err == nil {
		t.Fatal("priv without auth accepted")
	}
	if _, err := (Security{User: "barnacle", PrivProtocol: "DES", PrivPass: "privpass123"}).goSNMP(); err == nil {
		t.Fatal("DES without auth accepted")
	}
	g, err := (Security{}).goSNMP()
	if err != nil || g.Version != gosnmp.Version2c {
		t.Fatalf("community session = %+v err=%v", g, err)
	}

	raw := mustV3(t, Security{User: "barnacle"})
	if _, err := ParseTrap(raw, Security{User: "barnacle", AuthProtocol: "SHA", AuthPass: "authpass123", EngineID: "engine"}); err == nil {
		t.Fatal("noAuth trap decoded with auth credentials")
	}
	if _, err := ParseTrap([]byte{0x30, 0x03, 0x02, 0x01, 0x03}, Security{User: "barnacle"}); err == nil {
		t.Fatal("truncated v3 accepted")
	}
}

func TestTrapV2FallbackOIDAndInform(t *testing.T) {
	inform := gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.InformRequest,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(9)},
			{Name: ".1.3.6.1.4.1.9.1.1", Type: gosnmp.OctetString, Value: "widget"},
		},
	}
	got, err := ParseTrap(mustPacket(t, inform), Security{Community: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if got.OID != "1.3.6.1.4.1.9.1.1" || got.Name != "" {
		t.Fatalf("inform %+v", got)
	}

	onlyUpTime := gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(9)},
		},
	}
	got, err = ParseTrap(mustPacket(t, onlyUpTime), Security{Community: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if got.OID != "" {
		t.Fatalf("uptime-only trap OID %q", got.OID)
	}

	empty := gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1,
	}
	got, err = ParseTrap(mustPacket(t, empty), Security{Community: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if got.VarBinds != nil {
		t.Fatalf("empty binds %+v", got.VarBinds)
	}
}

func TestTrapV1EnterpriseWithoutOID(t *testing.T) {
	if got := v1OID(&gosnmp.SnmpPacket{GenericTrap: 6, SpecificTrap: 3}); got != "" {
		t.Fatalf("empty enterprise OID %q", got)
	}
}

func TestIfIndexFromOIDSuffix(t *testing.T) {
	trap := Trap{VarBinds: []VarBind{{OID: oidIfIndex + ".9", Value: "not-a-number"}}}
	n, ok := trap.IfIndex()
	if !ok || n != 9 {
		t.Fatalf("ifIndex %d ok %t", n, ok)
	}
	trap = Trap{VarBinds: []VarBind{{OID: oidIfIndex, Value: "0"}}}
	if _, ok := trap.IfIndex(); ok {
		t.Fatal("zero ifIndex accepted")
	}
	trap = Trap{VarBinds: []VarBind{{OID: "1.2.3", Value: "1"}}}
	if _, ok := trap.IfIndex(); ok {
		t.Fatal("unrelated oid accepted")
	}
}

func TestFormatValueAndOIDHelpers(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{nil, ""},
		{"plain", "plain"},
		{".1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.0"},
		{[]byte(nil), ""},
		{[]byte("eth0"), "eth0"},
		{[]byte{0x00, 0x01}, "0001"},
		{[]byte("\t"), "\t"},
		{int(3), "3"},
		{int32(4), "4"},
		{int64(5), "5"},
		{uint(6), "6"},
		{uint32(7), "7"},
		{uint64(8), "8"},
		{true, "true"},
	}
	for _, tc := range cases {
		if got := formatValue(tc.in); got != tc.want {
			t.Fatalf("formatValue(%v) = %q want %q", tc.in, got, tc.want)
		}
	}
	if printable([]byte{0x00}) {
		t.Fatal("nul counted as printable")
	}
	if !printable([]byte("ok\t")) {
		t.Fatal("tab was rejected")
	}

	if got := normOID(" sysName "); got != "sysName" {
		t.Fatalf("normOID = %q", got)
	}
	if _, ok := numericOID(""); ok {
		t.Fatal("empty oid accepted")
	}
	if _, ok := numericOID("1.2 3"); ok {
		t.Fatal("oid with space accepted")
	}
	if _, ok := numericOID("1..2"); ok {
		t.Fatal("empty arc accepted")
	}
	if _, ok := numericOID("1.2a"); ok {
		t.Fatal("non-digit arc accepted")
	}
	if _, ok := lastArc("123"); ok {
		t.Fatal("oid without a dot had an arc")
	}
	if _, ok := lastArc("1."); ok {
		t.Fatal("trailing dot had an arc")
	}
	if _, ok := lastArc("1.x"); ok {
		t.Fatal("non-numeric arc accepted")
	}
	if _, ok := lastArc("1.0"); ok {
		t.Fatal("zero arc accepted")
	}
	n, ok := lastArc("1.2.9")
	if !ok || n != 9 {
		t.Fatalf("lastArc = %d %t", n, ok)
	}

	if name, ok := StandardName(".1.3.6.1.6.3.1.1.5.2"); !ok || name != "warmStart" {
		t.Fatalf("warmStart %q %t", name, ok)
	}
	if _, ok := StandardName("1.2.3"); ok {
		t.Fatal("unknown oid named")
	}
}

func TestTrapCommunityPacketWithUserMalformed(t *testing.T) {
	if _, err := ParseTrap([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, Security{Community: "public", User: "barnacle"}); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("err = %v", err)
	}
}

func mustAuthV3(t *testing.T, sec Security) []byte {
	t.Helper()
	g, err := sec.goSNMP()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.SecurityParameters.InitSecurityKeys(); err != nil {
		t.Fatal(err)
	}
	pkt := g.MkSnmpPacket(gosnmp.SNMPv2Trap, []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(10)},
		{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: "." + OIDLinkUp},
	}, 0, 0)
	pkt.MsgID = 7
	pkt.RequestID = 7
	if usp, ok := pkt.SecurityParameters.(*gosnmp.UsmSecurityParameters); ok {
		usp.AuthoritativeEngineBoots = 1
		usp.AuthoritativeEngineTime = 1
	}
	if g.MsgFlags&gosnmp.AuthPriv > gosnmp.AuthNoPriv {
		if err := pkt.SecurityParameters.InitPacket(pkt); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
