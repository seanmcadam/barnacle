// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"context"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
)

func TestWalkAndGet(t *testing.T) {
	d := New(Snapshot{
		IfName:   map[int]string{1: "lo"},
		InOctets: map[int]uint64{1: 42},
	})
	client, err := d.Dial(context.Background(), snmp.Target{Address: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	names, err := client.Walk(context.Background(), snmp.OIDIfName)
	if err != nil || len(names) != 1 || names[0].Text != "lo" || !names[0].IsText {
		t.Fatalf("walk = %+v err=%v", names, err)
	}
	got, err := client.Get(context.Background(), []string{snmp.OIDIfHCInOctets + ".1"})
	if err != nil || len(got) != 1 || !got[0].OK || got[0].Uint != 42 {
		t.Fatalf("get = %+v err=%v", got, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Dial(context.Background(), snmp.Target{}); err == nil {
		t.Fatal("second dial should run out of snapshots")
	}
}
