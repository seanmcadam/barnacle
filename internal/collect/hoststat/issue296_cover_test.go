// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package hoststat_test

import (
	"context"
	"testing"
	"testing/fstest"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/hoststat"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestCollectCancelDiskNetAndZoneName(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	col, err := hoststat.New(hoststat.Options{
		Name: "host",
		Proc: fstest.MapFS{
			"stat":    &fstest.MapFile{Data: []byte("cpu 1 0 0 1 0 0 0 0\n")},
			"meminfo": &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")},
			"loadavg": &fstest.MapFile{Data: []byte("0.10 0.20 0.30 1/2 3\n")},
			"net/dev": &fstest.MapFile{Data: []byte("not-a-netdev\neth0: bad\n")},
		},
		Sys: fstest.MapFS{
			"class/thermal/thermal_zone0/temp": &fstest.MapFile{Data: []byte("41000\n")},
			"class/thermal/thermal_zone0/type": &fstest.MapFile{Data: []byte("cpu-thermal\nextra\n")},
		},
		Disks: []string{"/"},
		StatFS: func(string) (hoststat.Disk, error) {
			return hoststat.Disk{Total: 8, Free: 2, Avail: 1}, nil
		},
		Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil {
		t.Fatal("bad netdev was accepted")
	}
	found := false
	for _, sample := range got.Samples {
		if sample.Series.Name == model.MetricHostTemp {
			found = true
		}
	}
	if !found {
		t.Fatal("temperature sample missing")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(canceled); err == nil {
		t.Fatal("canceled collect succeeded")
	}

	if _, err := hoststat.Statfs("/no/such/barnacle-statfs"); err == nil {
		t.Fatal("missing path succeeded")
	}
	disk, err := hoststat.Statfs("/")
	if err != nil {
		t.Fatal(err)
	}
	if disk.Total == 0 {
		t.Fatal("root filesystem reported zero bytes")
	}

	ctx, cancel := context.WithCancel(context.Background())
	blocked, err := hoststat.New(hoststat.Options{
		Name: "host",
		Proc: fstest.MapFS{
			"stat":    &fstest.MapFile{Data: []byte("cpu 1 0 0 1 0 0 0 0\n")},
			"meminfo": &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")},
			"loadavg": &fstest.MapFile{Data: []byte("0.10 0.20 0.30 1/2 3\n")},
			"net/dev": &fstest.MapFile{Data: []byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n")},
		},
		Sys:   fstest.MapFS{},
		Disks: []string{"/", "/boot"},
		StatFS: func(string) (hoststat.Disk, error) {
			cancel()
			return hoststat.Disk{Total: 8, Free: 2, Avail: 1}, nil
		},
		Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocked.Collect(ctx); err == nil {
		t.Fatal("cancel during disk walk succeeded")
	}
}
