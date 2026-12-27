// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestProbeHostnameMatchHonorsContext(t *testing.T) {
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	t.Cleanup(func() { net.DefaultResolver = prev })

	cfg := config.Config{Targets: []config.Target{{
		Name: "switch", Address: "switch.example",
		SNMP: &config.SNMP{Port: 1161, Version: config.SNMPV2c, Community: "public"},
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := probe.Run(ctx, probe.Options{
			Host: "192.0.2.10", Config: cfg, Transport: &pfake.Transport{},
			Timeout: 200 * time.Millisecond,
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hostname match ignored the probe context")
	}
}
