// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestLogsPage(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.Targets = []config.Target{{
		Name: "switch", Address: "192.0.2.9",
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1}}},
	}}
	ctx := context.Background()
	if err := f.store.AppendLogs(ctx, []model.LogEvent{{
		Time: now, Host: "mymachine", Facility: 4, Severity: 2, Message: "su root failed",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.AppendTraps(ctx, []model.TrapEvent{{
		Time: now, Source: "192.0.2.9", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown",
		VarBinds: []model.VarBind{{OID: "1.3.6.1.2.1.2.2.1.1.1", Value: "1"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutOutage(ctx, model.Outage{Target: model.LinkTarget("switch", "lo"), Start: now}); err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/logs")
	for _, part := range []string{
		`id="syslog"`, "mymachine", "su root failed", "auth", "crit",
		`id="traps"`, "linkDown", "1.3.6.1.6.3.1.1.5.3",
		`id="links"`, "switch", "lo", "down",
	} {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q\n%s", part, body)
		}
	}
	device := mustOK(t, f.handler(t), "/device/switch")
	if !strings.Contains(device, `id="interfaces"`) || !strings.Contains(device, "down") {
		t.Fatalf("device\n%s", device)
	}
}
