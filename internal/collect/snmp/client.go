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
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	// OIDIfName is ifName, indexed by ifIndex.
	OIDIfName = "1.3.6.1.2.1.31.1.1.1.1"
	// OIDIfDescr is ifDescr, used when ifName is empty or that walk fails.
	OIDIfDescr = "1.3.6.1.2.1.2.2.1.2"
	// OIDIfHCInOctets is the 64-bit inbound octet counter.
	OIDIfHCInOctets = "1.3.6.1.2.1.31.1.1.1.6"
	// OIDIfHCOutOctets is the 64-bit outbound octet counter.
	OIDIfHCOutOctets = "1.3.6.1.2.1.31.1.1.1.10"
	// OIDIfInOctets is the 32-bit inbound octet counter. ReadCounters
	// uses it when ifHCInOctets is missing. The poller reads only HC counters.
	OIDIfInOctets = "1.3.6.1.2.1.2.2.1.10"
	// OIDIfOutOctets is the 32-bit outbound octet counter. ReadCounters
	// uses it when ifHCOutOctets is missing. The poller reads only HC counters.
	OIDIfOutOctets = "1.3.6.1.2.1.2.2.1.16"
	// OIDIfInErrors is the 32-bit inbound error counter.
	OIDIfInErrors = "1.3.6.1.2.1.2.2.1.14"
	// OIDIfOutErrors is the 32-bit outbound error counter.
	OIDIfOutErrors = "1.3.6.1.2.1.2.2.1.20"

	// MaxWalkRows is the most PDUs one Walk returns. A larger table is
	// truncated so a runaway agent cannot exhaust memory.
	MaxWalkRows = 2048
)

var errWalkLimit = errors.New("snmp: walk limit")

// Target is one SNMP agent. Version is "2c" or "3".
type Target struct {
	Address      string
	Port         uint16
	Version      string
	Community    string
	User         string
	AuthProtocol string
	AuthPass     string
	PrivProtocol string
	PrivPass     string
	Timeout      time.Duration
	Retries      int
}

// Var is one SNMP value. OK is false when the agent has no such instance.
// IsText selects Text. Otherwise Uint is the counter.
type Var struct {
	OID    string
	Text   string
	Uint   uint64
	OK     bool
	IsText bool
}

// Client is one agent session. The collector dials a new client per poll.
type Client interface {
	Walk(ctx context.Context, oid string) ([]Var, error)
	Get(ctx context.Context, oids []string) ([]Var, error)
	Close() error
}

// Dialer opens a client. Tests pass a fake.
type Dialer interface {
	Dial(ctx context.Context, target Target) (Client, error)
}

// GoSNMP dials with github.com/gosnmp/gosnmp.
type GoSNMP struct{}

var _ Dialer = GoSNMP{}

// Dial connects to the agent. The community and passphrases are not
// included in errors.
func (GoSNMP) Dial(ctx context.Context, target Target) (Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := &gosnmp.GoSNMP{
		Target:    target.Address,
		Port:      target.Port,
		Timeout:   target.Timeout,
		Retries:   target.Retries,
		Context:   ctx,
		MaxOids:   gosnmp.MaxOids,
		Transport: "udp",
	}
	if g.Port == 0 {
		g.Port = 161
	}
	if g.Timeout <= 0 {
		g.Timeout = 2 * time.Second
	}
	switch target.Version {
	case "", "2c":
		g.Version = gosnmp.Version2c
		g.Community = target.Community
	case "3":
		if err := applyV3(g, target); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("snmp: version %q", target.Version)
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp: dial %s: %w", target.Address, err)
	}
	return &goClient{g: g}, nil
}

func applyV3(g *gosnmp.GoSNMP, target Target) error {
	g.Version = gosnmp.Version3
	g.SecurityModel = gosnmp.UserSecurityModel
	usp := &gosnmp.UsmSecurityParameters{UserName: target.User}
	switch target.AuthProtocol {
	case "":
		g.MsgFlags = gosnmp.NoAuthNoPriv
	case "MD5":
		usp.AuthenticationProtocol = gosnmp.MD5
		usp.AuthenticationPassphrase = target.AuthPass
		g.MsgFlags = gosnmp.AuthNoPriv
	case "SHA":
		usp.AuthenticationProtocol = gosnmp.SHA
		usp.AuthenticationPassphrase = target.AuthPass
		g.MsgFlags = gosnmp.AuthNoPriv
	case "SHA256":
		usp.AuthenticationProtocol = gosnmp.SHA256
		usp.AuthenticationPassphrase = target.AuthPass
		g.MsgFlags = gosnmp.AuthNoPriv
	default:
		return fmt.Errorf("snmp: auth %q", target.AuthProtocol)
	}
	switch target.PrivProtocol {
	case "":
	case "DES":
		if target.AuthProtocol == "" {
			return fmt.Errorf("snmp: priv %q", target.PrivProtocol)
		}
		usp.PrivacyProtocol = gosnmp.DES
		usp.PrivacyPassphrase = target.PrivPass
		g.MsgFlags = gosnmp.AuthPriv
	case "AES":
		if target.AuthProtocol == "" {
			return fmt.Errorf("snmp: priv %q", target.PrivProtocol)
		}
		usp.PrivacyProtocol = gosnmp.AES
		usp.PrivacyPassphrase = target.PrivPass
		g.MsgFlags = gosnmp.AuthPriv
	default:
		return fmt.Errorf("snmp: priv %q", target.PrivProtocol)
	}
	g.SecurityParameters = usp
	return nil
}

// getOIDs issues one SNMP Get. Production uses gosnmp.Get. Tests replace
// it for an empty Get response: gosnmp.Get returns a nil packet only
// together with an error, so the defensive empty-response check is
// otherwise unreachable.
var getOIDs = func(g *gosnmp.GoSNMP, oids []string) (*gosnmp.SnmpPacket, error) {
	return g.Get(oids)
}

type goClient struct {
	g *gosnmp.GoSNMP
}

func (c *goClient) Walk(ctx context.Context, oid string) ([]Var, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.g.Context = ctx
	out := make([]Var, 0, 32)
	err := c.g.Walk(oid, func(pdu gosnmp.SnmpPDU) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(out) >= MaxWalkRows {
			return errWalkLimit
		}
		out = append(out, fromPDU(pdu))
		return nil
	})
	if err != nil && !errors.Is(err, errWalkLimit) {
		return nil, fmt.Errorf("snmp: walk %s: %w", oid, err)
	}
	return out, nil
}

func (c *goClient) Get(ctx context.Context, oids []string) ([]Var, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(oids) == 0 {
		return nil, nil
	}
	c.g.Context = ctx
	out := make([]Var, 0, len(oids))
	for start := 0; start < len(oids); start += gosnmp.MaxOids {
		end := start + gosnmp.MaxOids
		if end > len(oids) {
			end = len(oids)
		}
		packet, err := getOIDs(c.g, oids[start:end])
		if err != nil {
			return nil, fmt.Errorf("snmp: get: %w", err)
		}
		if packet == nil {
			return nil, fmt.Errorf("snmp: get: empty response")
		}
		for _, pdu := range packet.Variables {
			out = append(out, fromPDU(pdu))
		}
	}
	if len(out) != len(oids) {
		return nil, fmt.Errorf("snmp: get: %d values for %d oids", len(out), len(oids))
	}
	return out, nil
}

func (c *goClient) Close() error {
	if c.g == nil || c.g.Conn == nil {
		return nil
	}
	err := c.g.Conn.Close()
	c.g.Conn = nil
	return err
}

func fromPDU(pdu gosnmp.SnmpPDU) Var {
	v := Var{OID: strings.TrimPrefix(pdu.Name, ".")}
	switch pdu.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
		return v
	case gosnmp.OctetString:
		switch x := pdu.Value.(type) {
		case string:
			v.Text = x
			v.IsText = true
			v.OK = true
		case []byte:
			v.Text = string(x)
			v.IsText = true
			v.OK = true
		}
		return v
	case gosnmp.ObjectIdentifier:
		if s, ok := pdu.Value.(string); ok && s != "" {
			v.Text = strings.TrimPrefix(s, ".")
			v.IsText = true
			v.OK = true
		}
		return v
	default:
		u, ok := asUint(pdu.Value)
		if !ok {
			return v
		}
		v.Uint = u
		v.OK = true
		return v
	}
}

func asUint(value any) (uint64, bool) {
	switch n := value.(type) {
	case uint64:
		return n, true
	case uint32:
		return uint64(n), true
	case uint16:
		return uint64(n), true
	case uint8:
		return uint64(n), true
	case uint:
		return uint64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int32:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case *big.Int:
		if n == nil || n.Sign() < 0 || !n.IsUint64() {
			return 0, false
		}
		return n.Uint64(), true
	default:
		return 0, false
	}
}
