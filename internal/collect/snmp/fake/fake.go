// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fake is the test double for snmp.Dialer.
// Each Dial returns the next Snapshot. Walk and Get read that snapshot.
package fake

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
)

// Snapshot is one poll of an agent. IfNameErr and IfDescrErr fail that walk.
type Snapshot struct {
	IfName      map[int]string
	IfDescr     map[int]string
	IfNameErr   error
	IfDescrErr  error
	InOctets    map[int]uint64
	OutOctets   map[int]uint64
	InOctets32  map[int]uint64
	OutOctets32 map[int]uint64
	InErrors    map[int]uint64
	OutErrors   map[int]uint64
	// MissingHC hides ifHCInOctets and ifHCOutOctets so a read falls
	// back to the 32-bit ifTable counters.
	MissingHC bool
}

// Dialer returns snapshots in order. Gets records every Get OID list.
// Walks records every Walk OID.
type Dialer struct {
	mu    sync.Mutex
	snaps []Snapshot
	n     int
	Gets  [][]string
	Walks []string
	Err   error
}

var _ snmp.Dialer = (*Dialer)(nil)

// New returns a dialer that serves snaps in order.
func New(snaps ...Snapshot) *Dialer {
	return &Dialer{snaps: append([]Snapshot(nil), snaps...)}
}

// Dial returns the next snapshot, or Err when Err is set.
func (d *Dialer) Dial(ctx context.Context, target snmp.Target) (snmp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Err != nil {
		return nil, d.Err
	}
	if d.n >= len(d.snaps) {
		return nil, errors.New("snmp: fake has no poll")
	}
	snap := d.snaps[d.n]
	d.n++
	return &client{dialer: d, snap: snap}, nil
}

type client struct {
	dialer *Dialer
	snap   Snapshot
}

func (c *client) Walk(ctx context.Context, oid string) ([]snmp.Var, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base := strings.TrimPrefix(oid, ".")
	c.dialer.mu.Lock()
	c.dialer.Walks = append(c.dialer.Walks, base)
	c.dialer.mu.Unlock()
	var src map[int]string
	switch base {
	case snmp.OIDIfName:
		if c.snap.IfNameErr != nil {
			return nil, c.snap.IfNameErr
		}
		src = c.snap.IfName
	case snmp.OIDIfDescr:
		if c.snap.IfDescrErr != nil {
			return nil, c.snap.IfDescrErr
		}
		src = c.snap.IfDescr
	default:
		return nil, nil
	}
	indexes := make([]int, 0, len(src))
	for index := range src {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	out := make([]snmp.Var, 0, len(indexes))
	for _, index := range indexes {
		out = append(out, snmp.Var{
			OID:    base + "." + strconv.Itoa(index),
			Text:   src[index],
			OK:     true,
			IsText: true,
		})
	}
	return out, nil
}

func (c *client) Get(ctx context.Context, oids []string) ([]snmp.Var, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	copied := append([]string(nil), oids...)
	c.dialer.mu.Lock()
	c.dialer.Gets = append(c.dialer.Gets, copied)
	c.dialer.mu.Unlock()
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		out[i] = c.lookup(oid)
	}
	return out, nil
}

func (c *client) Close() error { return nil }

func (c *client) lookup(oid string) snmp.Var {
	oid = strings.TrimPrefix(oid, ".")
	v := snmp.Var{OID: oid}
	index, kind, ok := splitCounter(oid)
	if !ok {
		return v
	}
	var table map[int]uint64
	switch kind {
	case snmp.OIDIfHCInOctets:
		if c.snap.MissingHC {
			return v
		}
		table = c.snap.InOctets
	case snmp.OIDIfHCOutOctets:
		if c.snap.MissingHC {
			return v
		}
		table = c.snap.OutOctets
	case snmp.OIDIfInOctets:
		table = c.snap.InOctets32
		if table == nil {
			table = c.snap.InOctets
		}
	case snmp.OIDIfOutOctets:
		table = c.snap.OutOctets32
		if table == nil {
			table = c.snap.OutOctets
		}
	case snmp.OIDIfInErrors:
		table = c.snap.InErrors
	case snmp.OIDIfOutErrors:
		table = c.snap.OutErrors
	default:
		return v
	}
	value, ok := table[index]
	if !ok {
		return v
	}
	v.OK = true
	v.Uint = value
	return v
}

func splitCounter(oid string) (int, string, bool) {
	for _, base := range []string{snmp.OIDIfHCInOctets, snmp.OIDIfHCOutOctets, snmp.OIDIfInOctets, snmp.OIDIfOutOctets, snmp.OIDIfInErrors, snmp.OIDIfOutErrors} {
		prefix := base + "."
		if !strings.HasPrefix(oid, prefix) {
			continue
		}
		n, err := strconv.Atoi(oid[len(prefix):])
		if err != nil || n <= 0 || strings.Contains(oid[len(prefix):], ".") {
			return 0, "", false
		}
		return n, base, true
	}
	return 0, "", false
}
