// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestTrapV1ColdStartGolden(t *testing.T) {
	t.Run("a v1 coldStart golden keeps the numeric OID and the name coldStart", func(t *testing.T) {
		raw := mustPacket(t, v1ColdStart())
		testutil.Golden(t, filepath.Join("testdata", "trap-v1-coldstart.input"), packetInput("gosnmp fixture, SNMPv1 coldStart", raw))
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "trap-v1-coldstart.input"))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := hex.DecodeString(string(trimSpace(body)))
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseTrap(decoded, Security{Community: "public"})
		if err != nil {
			t.Fatal(err)
		}
		if got.Version != 1 || got.OID != OIDColdStart || got.Name != "coldStart" {
			t.Fatalf("%+v", got)
		}
		if got.Agent != "192.0.2.10" {
			t.Fatalf("agent %q", got.Agent)
		}
		testutil.Golden(t, filepath.Join("testdata", "trap-v1-coldstart.golden"), formatTrap(got))
	})
}

func TestTrapV2LinkDownGolden(t *testing.T) {
	t.Run("a v2c linkDown golden carries the interface index", func(t *testing.T) {
		raw := mustPacket(t, v2LinkDown(7))
		testutil.Golden(t, filepath.Join("testdata", "trap-v2c-linkdown.input"), packetInput("gosnmp fixture, SNMPv2c linkDown ifIndex 7", raw))
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "trap-v2c-linkdown.input"))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := hex.DecodeString(string(trimSpace(body)))
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseTrap(decoded, Security{Community: "public"})
		if err != nil {
			t.Fatal(err)
		}
		if got.Version != 2 || got.OID != OIDLinkDown || got.Name != "linkDown" {
			t.Fatalf("%+v", got)
		}
		index, ok := got.IfIndex()
		if !ok || index != 7 {
			t.Fatalf("ifIndex %d ok %t binds %+v", index, ok, got.VarBinds)
		}
		if _, err := ParseTrap(decoded, Security{Community: "private"}); err == nil {
			t.Fatal("wrong community was accepted")
		}
		testutil.Golden(t, filepath.Join("testdata", "trap-v2c-linkdown.golden"), formatTrap(got))
	})
}

func TestStandardTrapNames(t *testing.T) {
	names := []string{"coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure"}
	for generic, name := range names {
		t.Run(name, func(t *testing.T) {
			pkt := v1ColdStart()
			pkt.GenericTrap = generic
			raw := mustPacket(t, pkt)
			got, err := ParseTrap(raw, Security{Community: "public"})
			if err != nil {
				t.Fatal(err)
			}
			if got.Name != name || got.OID != "1.3.6.1.6.3.1.1.5."+strconv.Itoa(generic+1) {
				t.Fatalf("%+v", got)
			}
		})
	}
	enterprise := v1ColdStart()
	enterprise.GenericTrap = 6
	enterprise.SpecificTrap = 9
	enterprise.Enterprise = ".1.3.6.1.4.1.9"
	raw := mustPacket(t, enterprise)
	got, err := ParseTrap(raw, Security{Community: "public"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "" || got.OID != "1.3.6.1.4.1.9.0.9" {
		t.Fatalf("enterprise %+v", got)
	}
}

func TestTrapMalformed(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x30, 0x03, 0x02, 0x01, 0x01},
		bytesRepeat(MaxTrapPacket + 1),
	}
	for i, in := range cases {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			if _, err := ParseTrap(in, Security{Community: "public"}); err == nil {
				t.Fatal("accepted malformed input")
			}
		})
	}
	get := gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.GetRequest,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{{Name: "1.3.6.1.2.1.1.1.0", Type: gosnmp.Null}},
	}
	raw := mustPacket(t, get)
	if _, err := ParseTrap(raw, Security{Community: "public"}); err == nil {
		t.Fatal("accepted a get request")
	}
}

func TestTrapCommunityAndUser(t *testing.T) {
	t.Run("a v2c trap decodes the same way when an SNMPv3 user is also configured", func(t *testing.T) {
		decoded := goldenPacket(t, filepath.Join("testdata", "trap-v2c-linkdown.input"))
		community := Security{Community: "public"}
		both := Security{
			Community:    "public",
			User:         "barnacle",
			AuthProtocol: "SHA",
			AuthPass:     "authpass123",
			PrivProtocol: "AES",
			PrivPass:     "privpass123",
		}
		want, err := ParseTrap(decoded, community)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseTrap(decoded, both)
		if err != nil {
			t.Fatal(err)
		}
		if !sameTrap(got, want) || got.Name != "linkDown" || got.Version != 2 {
			t.Fatalf("community %+v\nwith user %+v", want, got)
		}
		index, ok := got.IfIndex()
		if !ok || index != 7 {
			t.Fatalf("ifIndex %d ok %t", index, ok)
		}
		if _, err := ParseTrap(decoded, Security{Community: "private", User: "barnacle"}); err == nil {
			t.Fatal("wrong community was accepted")
		}
	})

	t.Run("a v1 trap decodes when an SNMPv3 user is also configured", func(t *testing.T) {
		raw := mustPacket(t, v1ColdStart())
		want, err := ParseTrap(raw, Security{Community: "public"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseTrap(raw, Security{Community: "public", User: "barnacle", AuthProtocol: "SHA", AuthPass: "authpass123"})
		if err != nil {
			t.Fatal(err)
		}
		if !sameTrap(got, want) || got.Name != "coldStart" || got.Version != 1 {
			t.Fatalf("community %+v\nwith user %+v", want, got)
		}
	})

	t.Run("a v3 trap still requires the user when a community is also configured", func(t *testing.T) {
		sec := Security{Community: "public", User: "barnacle"}
		raw := mustV3(t, Security{User: "barnacle"})
		if _, err := ParseTrap(raw, Security{Community: "public"}); err == nil {
			t.Fatal("v3 without a user was accepted")
		}
		got, err := ParseTrap(raw, sec)
		if err != nil {
			t.Fatal(err)
		}
		if got.Version != 3 || got.Name != "linkUp" || got.OID != OIDLinkUp {
			t.Fatalf("%+v", got)
		}
		userOnly, err := ParseTrap(raw, Security{User: "barnacle"})
		if err != nil {
			t.Fatal(err)
		}
		if !sameTrap(got, userOnly) {
			t.Fatalf("with community %+v\nuser only %+v", got, userOnly)
		}
	})
}

func goldenPacket(t *testing.T, path string) []byte {
	t.Helper()
	_, body, err := testutil.ReadInput(path)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := hex.DecodeString(string(trimSpace(body)))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mustV3(t *testing.T, sec Security) []byte {
	t.Helper()
	g, err := sec.goSNMP()
	if err != nil {
		t.Fatal(err)
	}
	pkt := g.MkSnmpPacket(gosnmp.SNMPv2Trap, []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(10)},
		{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.4"},
	}, 0, 0)
	pkt.MsgID = 7
	pkt.RequestID = 7
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sameTrap(a, b Trap) bool {
	if a.Version != b.Version || a.OID != b.OID || a.Name != b.Name || a.Agent != b.Agent || len(a.VarBinds) != len(b.VarBinds) {
		return false
	}
	for i := range a.VarBinds {
		if a.VarBinds[i] != b.VarBinds[i] {
			return false
		}
	}
	return true
}

func TestTrapV3NoAuth(t *testing.T) {
	sec := Security{User: "barnacle"}
	g, err := sec.goSNMP()
	if err != nil {
		t.Fatal(err)
	}
	pkt := g.MkSnmpPacket(gosnmp.SNMPv2Trap, []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(10)},
		{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.4"},
	}, 0, 0)
	pkt.MsgID = 7
	pkt.RequestID = 7
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTrap(raw, Security{}); err == nil {
		t.Fatal("v3 without credentials was accepted")
	}
	got, err := ParseTrap(raw, sec)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 3 || got.Name != "linkUp" || got.OID != OIDLinkUp {
		t.Fatalf("%+v", got)
	}
}

func v1ColdStart() gosnmp.SnmpPacket {
	return gosnmp.SnmpPacket{
		Version:      gosnmp.Version1,
		Community:    "public",
		PDUType:      gosnmp.Trap,
		Enterprise:   ".1.3.6.1.4.1.8072.3.2.10",
		AgentAddress: "192.0.2.10",
		GenericTrap:  0,
		SpecificTrap: 0,
		Timestamp:    217818,
		Variables: []gosnmp.SnmpPDU{{
			Name:  ".1.3.6.1.2.1.1.5.0",
			Type:  gosnmp.OctetString,
			Value: "switch",
		}},
	}
}

func v2LinkDown(index int) gosnmp.SnmpPacket {
	return gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1000)},
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.6.3.1.1.5.3"},
			{Name: ".1.3.6.1.2.1.2.2.1.1." + strconv.Itoa(index), Type: gosnmp.Integer, Value: index},
		},
	}
}

func mustPacket(t *testing.T, pkt gosnmp.SnmpPacket) []byte {
	t.Helper()
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func packetInput(source string, raw []byte) []byte {
	return fmt.Appendf(nil, "# source: %s\n%s\n", source, hex.EncodeToString(raw))
}

func formatTrap(t Trap) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "version=%d\noid=%s\nname=%s\nagent=%s\nifIndex=", t.Version, t.OID, t.Name, t.Agent)
	if n, ok := t.IfIndex(); ok {
		fmt.Fprintf(&b, "%d", n)
	}
	b.WriteByte('\n')
	for _, vb := range t.VarBinds {
		fmt.Fprintf(&b, "varbind %s=%s\n", vb.OID, vb.Value)
	}
	return []byte(b.String())
}

func trimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func bytesRepeat(n int) []byte {
	return make([]byte, n)
}
