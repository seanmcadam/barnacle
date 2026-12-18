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
	"io"
	"log"
	"strconv"
	"strings"
	"unicode"

	"github.com/gosnmp/gosnmp"
)

const (
	// OIDColdStart is the SNMPv2-MIB coldStart notification.
	OIDColdStart = "1.3.6.1.6.3.1.1.5.1"
	// OIDWarmStart is the SNMPv2-MIB warmStart notification.
	OIDWarmStart = "1.3.6.1.6.3.1.1.5.2"
	// OIDLinkDown is the IF-MIB linkDown notification.
	OIDLinkDown = "1.3.6.1.6.3.1.1.5.3"
	// OIDLinkUp is the IF-MIB linkUp notification.
	OIDLinkUp = "1.3.6.1.6.3.1.1.5.4"
	// OIDAuthenticationFailure is the SNMPv2-MIB authenticationFailure notification.
	OIDAuthenticationFailure = "1.3.6.1.6.3.1.1.5.5"

	oidSnmpTrap  = "1.3.6.1.6.3.1.1.4.1.0"
	oidSysUpTime = "1.3.6.1.2.1.1.3.0"
	oidIfIndex   = "1.3.6.1.2.1.2.2.1.1"

	// MaxTrapPacket is the largest trap packet the parser accepts.
	MaxTrapPacket = 64 * 1024
)

// VarBind is one variable binding from a trap.
// OID is numeric, without a leading dot. Value is the textual form.
type VarBind struct {
	OID   string
	Value string
}

// Trap is one decoded SNMP trap or inform.
// OID is numeric. Name is set for the five standard traps. Agent is the
// SNMPv1 agent-addr; it is empty for v2c and v3. Version is 1, 2, or 3.
type Trap struct {
	Version  int
	OID      string
	Name     string
	Agent    string
	VarBinds []VarBind
}

// Security is the credential set used to decode a packet.
// An empty Community accepts any v1 or v2c community. User, when set,
// enables SNMPv3 with those USM parameters. Community and User may both
// be set: v1 and v2c packets use Community, and v3 packets use User.
type Security struct {
	Community    string
	User         string
	AuthProtocol string
	AuthPass     string
	PrivProtocol string
	PrivPass     string
	EngineID     string
}

// StandardName returns the name of a standard trap OID.
// The boolean is false for every other OID. A leading dot is ignored.
func StandardName(oid string) (string, bool) {
	switch normOID(oid) {
	case OIDColdStart:
		return "coldStart", true
	case OIDWarmStart:
		return "warmStart", true
	case OIDLinkDown:
		return "linkDown", true
	case OIDLinkUp:
		return "linkUp", true
	case OIDAuthenticationFailure:
		return "authenticationFailure", true
	default:
		return "", false
	}
}

// IfIndex returns the interface index carried by a link trap.
// It reads an ifIndex varbind. The boolean is false when the trap has none.
func (t Trap) IfIndex() (int, bool) {
	for _, vb := range t.VarBinds {
		oid := normOID(vb.OID)
		if oid != oidIfIndex && !strings.HasPrefix(oid, oidIfIndex+".") {
			continue
		}
		if n, err := strconv.Atoi(vb.Value); err == nil && n > 0 {
			return n, true
		}
		if arc, ok := lastArc(oid); ok && strings.HasPrefix(oid, oidIfIndex+".") {
			return arc, true
		}
	}
	return 0, false
}

// ParseTrap decodes one SNMP trap PDU.
// v1 and v2c are accepted. v3 is accepted when sec holds a user. A user
// configured beside a community does not change v1 or v2c decoding: those
// packets are not passed through USM. Informs are decoded the same way as
// traps. Other PDU types are rejected.
func ParseTrap(packet []byte, sec Security) (Trap, error) {
	if len(packet) == 0 {
		return Trap{}, fmt.Errorf("parse: trap: empty")
	}
	if len(packet) > MaxTrapPacket {
		return Trap{}, fmt.Errorf("parse: trap: %d bytes", len(packet))
	}
	decoded, err := sec.decode(packet)
	if err != nil {
		return Trap{}, err
	}
	switch decoded.Version {
	case gosnmp.Version1, gosnmp.Version2c:
		if sec.Community != "" && decoded.Community != sec.Community {
			return Trap{}, fmt.Errorf("parse: trap: community")
		}
	case gosnmp.Version3:
		if sec.User == "" {
			return Trap{}, fmt.Errorf("parse: trap: v3 requires credentials")
		}
	default:
		return Trap{}, fmt.Errorf("parse: trap: version")
	}
	switch decoded.PDUType {
	case gosnmp.Trap, gosnmp.SNMPv2Trap, gosnmp.InformRequest:
	default:
		return Trap{}, fmt.Errorf("parse: trap: pdu")
	}
	if decoded.Version == gosnmp.Version1 || decoded.PDUType == gosnmp.Trap {
		return trapV1(decoded), nil
	}
	return trapV2(decoded), nil
}

// decode unmarshals packet with the security model that matches its version.
// v1 and v2c use the community session even when User is set. USM is
// applied only after that attempt does not yield a community packet, and
// only when a user is configured.
func (s Security) decode(packet []byte) (*gosnmp.SnmpPacket, error) {
	decoded, err := unmarshalTrap(packet, s.communitySession(gosnmp.Version2c))
	if err == nil && communityPacket(decoded) {
		return decoded, nil
	}
	if s.User == "" {
		if err == nil && decoded != nil && decoded.Version == gosnmp.Version3 {
			return nil, fmt.Errorf("parse: trap: v3 requires credentials")
		}
		return nil, fmt.Errorf("parse: trap: malformed")
	}
	g, err := s.goSNMP()
	if err != nil {
		return nil, err
	}
	decoded, err = unmarshalTrap(packet, g)
	if err != nil || decoded == nil {
		return nil, fmt.Errorf("parse: trap: malformed")
	}
	return decoded, nil
}

func communityPacket(pkt *gosnmp.SnmpPacket) bool {
	return pkt != nil && (pkt.Version == gosnmp.Version1 || pkt.Version == gosnmp.Version2c)
}

func unmarshalTrap(packet []byte, g *gosnmp.GoSNMP) (*gosnmp.SnmpPacket, error) {
	decoded, err := g.UnmarshalTrap(packet, false)
	if err != nil || decoded == nil {
		return nil, err
	}
	return decoded, nil
}

func (s Security) communitySession(version gosnmp.SnmpVersion) *gosnmp.GoSNMP {
	return &gosnmp.GoSNMP{
		Version:   version,
		Community: s.Community,
		Timeout:   0,
		Retries:   0,
		Logger:    gosnmp.NewLogger(log.New(io.Discard, "", 0)),
	}
}

func (s Security) goSNMP() (*gosnmp.GoSNMP, error) {
	g := s.communitySession(gosnmp.Version2c)
	if s.User == "" {
		return g, nil
	}
	g.Version = gosnmp.Version3
	g.SecurityModel = gosnmp.UserSecurityModel
	usp := &gosnmp.UsmSecurityParameters{
		UserName:              s.User,
		AuthoritativeEngineID: s.EngineID,
	}
	switch s.AuthProtocol {
	case "":
		g.MsgFlags = gosnmp.NoAuthNoPriv
	case "MD5":
		usp.AuthenticationProtocol = gosnmp.MD5
		usp.AuthenticationPassphrase = s.AuthPass
		g.MsgFlags = gosnmp.AuthNoPriv
	case "SHA":
		usp.AuthenticationProtocol = gosnmp.SHA
		usp.AuthenticationPassphrase = s.AuthPass
		g.MsgFlags = gosnmp.AuthNoPriv
	case "SHA256":
		usp.AuthenticationProtocol = gosnmp.SHA256
		usp.AuthenticationPassphrase = s.AuthPass
		g.MsgFlags = gosnmp.AuthNoPriv
	default:
		return nil, fmt.Errorf("parse: trap: auth")
	}
	switch s.PrivProtocol {
	case "":
	case "DES":
		if s.AuthProtocol == "" {
			return nil, fmt.Errorf("parse: trap: priv")
		}
		usp.PrivacyProtocol = gosnmp.DES
		usp.PrivacyPassphrase = s.PrivPass
		g.MsgFlags = gosnmp.AuthPriv
	case "AES":
		if s.AuthProtocol == "" {
			return nil, fmt.Errorf("parse: trap: priv")
		}
		usp.PrivacyProtocol = gosnmp.AES
		usp.PrivacyPassphrase = s.PrivPass
		g.MsgFlags = gosnmp.AuthPriv
	default:
		return nil, fmt.Errorf("parse: trap: priv")
	}
	g.SecurityParameters = usp
	return g, nil
}

func trapV1(pkt *gosnmp.SnmpPacket) Trap {
	oid := v1OID(pkt)
	name, _ := StandardName(oid)
	t := Trap{
		Version:  1,
		OID:      oid,
		Name:     name,
		Agent:    pkt.AgentAddress,
		VarBinds: varBinds(pkt.Variables),
	}
	return t
}

func v1OID(pkt *gosnmp.SnmpPacket) string {
	switch pkt.GenericTrap {
	case 0:
		return OIDColdStart
	case 1:
		return OIDWarmStart
	case 2:
		return OIDLinkDown
	case 3:
		return OIDLinkUp
	case 4:
		return OIDAuthenticationFailure
	default:
		enterprise := normOID(pkt.Enterprise)
		if enterprise == "" {
			return ""
		}
		return enterprise + ".0." + strconv.Itoa(pkt.SpecificTrap)
	}
}

func trapV2(pkt *gosnmp.SnmpPacket) Trap {
	version := 2
	if pkt.Version == gosnmp.Version3 {
		version = 3
	}
	t := Trap{Version: version, VarBinds: varBinds(pkt.Variables)}
	for _, vb := range t.VarBinds {
		if normOID(vb.OID) == oidSnmpTrap {
			t.OID = normOID(vb.Value)
			break
		}
	}
	if t.OID == "" {
		for _, vb := range t.VarBinds {
			oid := normOID(vb.OID)
			if oid == oidSysUpTime {
				continue
			}
			t.OID = oid
			break
		}
	}
	t.Name, _ = StandardName(t.OID)
	return t
}

func varBinds(pdus []gosnmp.SnmpPDU) []VarBind {
	if len(pdus) == 0 {
		return nil
	}
	out := make([]VarBind, 0, len(pdus))
	for _, pdu := range pdus {
		out = append(out, VarBind{OID: normOID(pdu.Name), Value: formatValue(pdu.Value)})
	}
	return out
}

func formatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		if trimmed, ok := numericOID(x); ok {
			return trimmed
		}
		return x
	case []byte:
		if len(x) == 0 {
			return ""
		}
		if printable(x) {
			return string(x)
		}
		return hex.EncodeToString(x)
	case int:
		return strconv.Itoa(x)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint:
		return strconv.FormatUint(uint64(x), 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	default:
		return fmt.Sprint(x)
	}
}

func printable(b []byte) bool {
	for _, c := range string(b) {
		if c != '\t' && !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}

func normOID(oid string) string {
	if trimmed, ok := numericOID(oid); ok {
		return trimmed
	}
	return strings.TrimSpace(oid)
}

// numericOID reports the canonical dotted form. A leading dot, which some
// libraries add when they print an OID, is not part of the number.
func numericOID(oid string) (string, bool) {
	oid = strings.TrimSpace(oid)
	oid = strings.TrimPrefix(oid, ".")
	if oid == "" || strings.Contains(oid, " ") {
		return "", false
	}
	for _, part := range strings.Split(oid, ".") {
		if part == "" {
			return "", false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return "", false
			}
		}
	}
	return oid, true
}

func lastArc(oid string) (int, bool) {
	i := strings.LastIndex(oid, ".")
	if i < 0 || i == len(oid)-1 {
		return 0, false
	}
	n, err := strconv.Atoi(oid[i+1:])
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}
