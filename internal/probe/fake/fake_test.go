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
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

func TestSNMPCountersFilter(t *testing.T) {
	tr := &Transport{CounterSnaps: [][]snmp.IfaceCounters{{
		{Name: "eth0", Index: 1, InOctets: 10},
		{Name: "eth1", Index: 2, InOctets: 20},
	}}}
	got, err := tr.SNMPCounters(context.Background(), "192.0.2.1", 161, probe.SNMPFacts{}, []snmp.Iface{{Name: "wan", Index: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "wan" || got[0].Index != 2 || got[0].InOctets != 20 {
		t.Fatalf("index match %+v", got)
	}
	all, err := tr.SNMPCounters(context.Background(), "192.0.2.1", 161, probe.SNMPFacts{}, nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("empty ifaces %+v %v", all, err)
	}
	named, err := tr.SNMPCounters(context.Background(), "192.0.2.1", 161, probe.SNMPFacts{}, []snmp.Iface{{Name: "eth0"}})
	if err != nil || len(named) != 1 || named[0].Name != "eth0" {
		t.Fatalf("name match %+v %v", named, err)
	}
}

func TestTransportErrorsAndDefaults(t *testing.T) {
	ctx := context.Background()
	tr := &Transport{PingErr: errors.New("ping"), AgentErr: errors.New("snmp"), PageErr: errors.New("http")}
	if _, err := tr.Ping(ctx, "192.0.2.1"); err == nil {
		t.Fatal("ping error")
	}
	if _, err := tr.SNMP(ctx, "192.0.2.1", 161, config.Config{}); err == nil {
		t.Fatal("snmp error")
	}
	if _, err := tr.HTTP(ctx, "http://192.0.2.1/"); err == nil {
		t.Fatal("http error")
	}
	ok := &Transport{}
	burst, err := ok.Ping(ctx, "192.0.2.1")
	if err != nil || burst.Target != "192.0.2.1" {
		t.Fatalf("default burst %+v %v", burst, err)
	}
	if name, err := ok.Reverse(ctx, "192.0.2.1"); err != nil || name != "192.0.2.1" {
		t.Fatalf("reverse %q %v", name, err)
	}
	if banner, err := ok.Banner(ctx, "192.0.2.1", 22); err != nil || banner == "" {
		t.Fatalf("banner %q %v", banner, err)
	}
	page, err := ok.HTTP(ctx, "http://192.0.2.1/")
	if err != nil || page.Status != 200 {
		t.Fatalf("http %+v %v", page, err)
	}
	if _, err := ok.StarlinkStatus(ctx, "192.168.100.1:9200"); err == nil {
		t.Fatal("empty dish status succeeded")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ok.Ping(canceled, "192.0.2.1"); err == nil {
		t.Fatal("canceled ping succeeded")
	}
}
