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
	if _, err := ok.Reverse(canceled, "192.0.2.1"); err == nil {
		t.Fatal("canceled reverse succeeded")
	}
	if _, err := ok.TCPOpen(canceled, "192.0.2.1", 22); err == nil {
		t.Fatal("canceled tcp succeeded")
	}
	if _, err := ok.UDPOpen(canceled, "192.0.2.1", 53, config.Config{}); err == nil {
		t.Fatal("canceled udp succeeded")
	}
	if _, err := ok.SNMP(canceled, "192.0.2.1", 161, config.Config{}); err == nil {
		t.Fatal("canceled snmp succeeded")
	}
	if _, err := ok.Banner(canceled, "192.0.2.1", 22); err == nil {
		t.Fatal("canceled banner succeeded")
	}
	if _, err := ok.HTTP(canceled, "http://192.0.2.1/"); err == nil {
		t.Fatal("canceled http succeeded")
	}
	if _, err := ok.DNS(canceled, "192.0.2.1"); err == nil {
		t.Fatal("canceled dns succeeded")
	}
	if _, err := ok.Starlink(canceled, "192.168.100.1:9200"); err == nil {
		t.Fatal("canceled starlink succeeded")
	}
	if _, err := ok.SNMPGet(canceled, "192.0.2.1", 161, probe.SNMPFacts{}, []string{"1.3.6.1.2.1.1.3.0"}); err == nil {
		t.Fatal("canceled get succeeded")
	}
	if _, err := ok.SNMPCounters(canceled, "192.0.2.1", 161, probe.SNMPFacts{}, nil); err == nil {
		t.Fatal("canceled counters succeeded")
	}
	if _, err := ok.StarlinkStatus(canceled, "192.168.100.1:9200"); err == nil {
		t.Fatal("canceled dish status succeeded")
	}

	ptr := &Transport{PTR: "gw.example", Ident: "SSH-2.0-lab"}
	if name, err := ptr.Reverse(ctx, "192.0.2.1"); err != nil || name != "gw.example" {
		t.Fatalf("ptr %q %v", name, err)
	}
	if banner, err := ptr.Banner(ctx, "192.0.2.1", 22); err != nil || banner != "SSH-2.0-lab" {
		t.Fatalf("ident %q %v", banner, err)
	}
	pages := &Transport{
		Pages:    map[string]probe.HTTPFacts{"http://192.0.2.1/": {Status: 204}},
		HTTPFail: map[string]error{"http://192.0.2.1/fail": errors.New("nope")},
	}
	page, err = pages.HTTP(ctx, "http://192.0.2.1/")
	if err != nil || page.Status != 204 {
		t.Fatalf("page %+v %v", page, err)
	}
	if _, err := pages.HTTP(ctx, "http://192.0.2.1/fail"); err == nil {
		t.Fatal("http fail succeeded")
	}
	miss, err := pages.HTTP(ctx, "http://192.0.2.1/other")
	if err != nil || miss.Status != 200 {
		t.Fatalf("miss %+v %v", miss, err)
	}
	if _, err := (&Transport{AnswerErr: errors.New("dns")}).DNS(ctx, "192.0.2.1"); err == nil {
		t.Fatal("dns error lost")
	}
	if _, err := (&Transport{DishErr: errors.New("dish")}).Starlink(ctx, "192.168.100.1:9200"); err == nil {
		t.Fatal("dish error lost")
	}
	if _, err := (&Transport{GetErr: errors.New("get")}).SNMPGet(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, nil); err == nil {
		t.Fatal("get error lost")
	}
	if _, err := (&Transport{CounterErr: errors.New("counters")}).SNMPCounters(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, nil); err == nil {
		t.Fatal("counter error lost")
	}
	status := &Transport{DishStatus: probe.StarlinkStatus{State: "CONNECTED"}}
	got, err := status.StarlinkStatus(ctx, "192.168.100.1:9200")
	if err != nil || got.State != "CONNECTED" || status.StatusCalls != 1 {
		t.Fatalf("status %+v %v calls=%d", got, err, status.StatusCalls)
	}
	if _, err := (&Transport{DishStatusErr: errors.New("status")}).StarlinkStatus(ctx, "192.168.100.1:9200"); err == nil {
		t.Fatal("status error lost")
	}
	filled, err := (&Transport{OIDs: map[string]probe.SNMPValue{"1.2.3": {Uint: 4, OK: true}}}).SNMPGet(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, []string{"1.2.3", "9.9.9"})
	if err != nil || len(filled) != 2 || filled[0].OID != "1.2.3" || filled[1].OK {
		t.Fatalf("oids %+v %v", filled, err)
	}
	agent := &Transport{Agent: probe.SNMPFacts{SysDescr: "lab"}}
	facts, err := agent.SNMP(ctx, "192.0.2.1", 1161, config.Config{})
	if err != nil || facts.Port != 1161 {
		t.Fatalf("agent port %+v %v", facts, err)
	}
	held := &Transport{Agent: probe.SNMPFacts{Port: 161, SysDescr: "kept"}}
	kept, err := held.SNMP(ctx, "192.0.2.1", 1161, config.Config{})
	if err != nil || kept.Port != 161 {
		t.Fatalf("kept port %+v %v", kept, err)
	}
	snaps := &Transport{CounterSnaps: [][]snmp.IfaceCounters{
		{{Name: "eth0", Index: 1, InOctets: 1}},
		{{Name: "eth0", Index: 1, InOctets: 2}},
	}}
	first, err := snaps.SNMPCounters(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, nil)
	if err != nil || first[0].InOctets != 1 {
		t.Fatalf("first snap %+v %v", first, err)
	}
	second, err := snaps.SNMPCounters(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, nil)
	if err != nil || second[0].InOctets != 2 {
		t.Fatalf("second snap %+v %v", second, err)
	}
	third, err := snaps.SNMPCounters(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, nil)
	if err != nil || third[0].InOctets != 2 {
		t.Fatalf("held snap %+v %v", third, err)
	}
	unmatched, err := snaps.SNMPCounters(ctx, "192.0.2.1", 161, probe.SNMPFacts{}, []snmp.Iface{{Name: "wan", Index: 9}})
	if err != nil || len(unmatched) != 0 {
		t.Fatalf("unmatched %+v %v", unmatched, err)
	}
}
