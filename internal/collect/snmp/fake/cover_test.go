// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"context"
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
)

func TestDialCancelAndError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := New(Snapshot{})
	if _, err := d.Dial(ctx, snmp.Target{}); err == nil {
		t.Fatal("cancelled dial succeeded")
	}
	d.Err = errors.New("dial down")
	if _, err := d.Dial(context.Background(), snmp.Target{}); err == nil {
		t.Fatal("dial error ignored")
	}
}

func TestGetCancelMissingHCAndUnknownOID(t *testing.T) {
	d := New(Snapshot{
		MissingHC:  true,
		InOctets32: map[int]uint64{1: 7},
		IfDescrErr: errors.New("ifDescr down"),
	})
	client, err := d.Dial(context.Background(), snmp.Target{Address: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Get(ctx, []string{snmp.OIDIfInOctets + ".1"}); err == nil {
		t.Fatal("cancelled get succeeded")
	}
	if _, err := client.Walk(ctx, snmp.OIDIfName); err == nil {
		t.Fatal("cancelled walk succeeded")
	}
	if _, err := client.Walk(context.Background(), snmp.OIDIfDescr); err == nil {
		t.Fatal("ifDescr error ignored")
	}
	got, err := client.Get(context.Background(), []string{
		snmp.OIDIfHCInOctets + ".1",
		snmp.OIDIfInOctets + ".1",
		"1.2.3",
		snmp.OIDIfInOctets + ".0",
		snmp.OIDIfInOctets + ".1.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].OK {
		t.Fatal("missing HC returned a value")
	}
	if !got[1].OK || got[1].Uint != 7 {
		t.Fatalf("32-bit counter %+v", got[1])
	}
	if got[2].OK || got[3].OK || got[4].OK {
		t.Fatalf("unknown oid returned a value: %+v", got)
	}
}

func TestWalkUnknownAndCounterTables(t *testing.T) {
	d := New(Snapshot{
		IfName:      map[int]string{1: "lo"},
		InOctets:    map[int]uint64{1: 11},
		OutOctets:   map[int]uint64{1: 12},
		OutOctets32: map[int]uint64{1: 13},
		InErrors:    map[int]uint64{1: 1},
		OutErrors:   map[int]uint64{1: 2},
		MissingHC:   true,
	})
	client, err := d.Dial(context.Background(), snmp.Target{Address: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := client.Walk(context.Background(), "1.2.3")
	if err != nil || unknown != nil {
		t.Fatalf("unknown walk = %+v %v", unknown, err)
	}
	got, err := client.Get(context.Background(), []string{
		snmp.OIDIfHCOutOctets + ".1",
		snmp.OIDIfOutOctets + ".1",
		snmp.OIDIfInOctets + ".1",
		snmp.OIDIfInErrors + ".1",
		snmp.OIDIfOutErrors + ".1",
		snmp.OIDIfInErrors + ".9",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].OK {
		t.Fatal("missing HC out returned a value")
	}
	if !got[1].OK || got[1].Uint != 13 {
		t.Fatalf("32-bit out %+v", got[1])
	}
	if !got[2].OK || got[2].Uint != 11 {
		t.Fatalf("in octets fallback %+v", got[2])
	}
	if !got[3].OK || got[3].Uint != 1 || !got[4].OK || got[4].Uint != 2 {
		t.Fatalf("errors %+v", got)
	}
	if got[5].OK {
		t.Fatal("missing index returned a value")
	}
}
