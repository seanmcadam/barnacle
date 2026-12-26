// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestProcStatGolden(t *testing.T) {
	_, body, err := testutil.ReadInput(filepath.Join("testdata", "proc-stat.input"))
	if err != nil {
		t.Fatal(err)
	}
	stat, err := ParseProcStat(body)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Aggregate.User != 100 || stat.Aggregate.System != 100 || stat.Aggregate.Idle != 600 {
		t.Fatalf("aggregate = %+v", stat.Aggregate)
	}
	if len(stat.CPUs) != 2 {
		t.Fatalf("cpus = %d", len(stat.CPUs))
	}
	testutil.Golden(t, filepath.Join("testdata", "proc-stat.golden"), formatCPUStat(stat))
	total, err := stat.Aggregate.Total()
	if err != nil || total != 800 {
		t.Fatalf("total = %d %v", total, err)
	}
	idle, err := stat.Aggregate.IdleAll()
	if err != nil || idle != 600 {
		t.Fatalf("idle = %d %v", idle, err)
	}
}

func TestCPUPercent(t *testing.T) {
	prev := CPU{User: 100, System: 50, Idle: 850}
	next := CPU{User: 200, System: 100, Idle: 900}
	got, ok := CPUPercent(prev, next)
	if !ok || got != 75 {
		t.Fatalf("percent = %v %v", got, ok)
	}
	if _, ok := CPUPercent(next, prev); ok {
		t.Fatal("reset produced a percent")
	}
	if _, ok := CPUPercent(prev, prev); ok {
		t.Fatal("zero delta produced a percent")
	}
	if _, ok := CPUPercent(CPU{User: 50, Idle: 50}, CPU{User: 40, Idle: 80}); ok {
		t.Fatal("idle growing faster than total produced a percent")
	}
}

func TestMemInfoGolden(t *testing.T) {
	_, body, err := testutil.ReadInput(filepath.Join("testdata", "meminfo.input"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := ParseMemInfo(body)
	if err != nil {
		t.Fatal(err)
	}
	if info.Total != 16384*1024 || info.Available != 8192*1024 {
		t.Fatalf("mem = %+v", info)
	}
	testutil.Golden(t, filepath.Join("testdata", "meminfo.golden"), formatMem(info))

	fallback, err := ParseMemInfo([]byte("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 5 kB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Available != 20*1024 {
		t.Fatalf("fallback available = %d", fallback.Available)
	}
}

func TestLoadavgGolden(t *testing.T) {
	_, body, err := testutil.ReadInput(filepath.Join("testdata", "loadavg.input"))
	if err != nil {
		t.Fatal(err)
	}
	load, err := ParseLoadavg(body)
	if err != nil {
		t.Fatal(err)
	}
	if load.One != 0.5 || load.Five != 0.25 || load.Fifteen != 0.1 {
		t.Fatalf("load = %+v", load)
	}
	testutil.Golden(t, filepath.Join("testdata", "loadavg.golden"), formatLoad(load))
}

func TestNetDevGolden(t *testing.T) {
	t.Run("parse: /proc/net/dev fixture yields interface counters", func(t *testing.T) {
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "netdev.input"))
		if err != nil {
			t.Fatal(err)
		}
		ifaces, err := ParseNetDev(body)
		if err != nil {
			t.Fatal(err)
		}
		if len(ifaces) != 2 || ifaces[1].Name != "eth0" || ifaces[1].RxBytes != 5000 || ifaces[1].TxBytes != 8000 {
			t.Fatalf("ifaces = %+v", ifaces)
		}
		testutil.Golden(t, filepath.Join("testdata", "netdev.golden"), formatIfaces(ifaces))
	})
}

func TestTempGolden(t *testing.T) {
	_, body, err := testutil.ReadInput(filepath.Join("testdata", "temp.input"))
	if err != nil {
		t.Fatal(err)
	}
	celsius, err := ParseTemp(body)
	if err != nil {
		t.Fatal(err)
	}
	if celsius != 42 {
		t.Fatalf("celsius = %v", celsius)
	}
	testutil.Golden(t, filepath.Join("testdata", "temp.golden"), []byte("celsius="+strconv.FormatFloat(celsius, 'f', -1, 64)+"\n"))
}

func TestProcRejects(t *testing.T) {
	if _, err := ParseProcStat([]byte("intr 1\n")); err == nil {
		t.Fatal("stat without cpu")
	}
	if _, err := ParseProcStat([]byte("cpu  1 2 no\n")); err == nil {
		t.Fatal("stat bad field")
	}
	if _, err := ParseMemInfo([]byte("MemFree: 1 kB\n")); err == nil {
		t.Fatal("meminfo without total")
	}
	if _, err := ParseMemInfo([]byte("MemTotal: 1 MB\n")); err == nil {
		t.Fatal("meminfo unit")
	}
	if _, err := ParseLoadavg([]byte("1.0 2.0\n")); err == nil {
		t.Fatal("short load")
	}
	if _, err := ParseLoadavg([]byte("NaN 0 0 1/1 1\n")); err == nil {
		t.Fatal("nan load")
	}
	if _, err := ParseNetDev([]byte("eth0: 1 2\n")); err == nil {
		t.Fatal("short netdev")
	}
	if _, err := ParseTemp([]byte("hot\n")); err == nil {
		t.Fatal("temp text")
	}
	if _, err := ParseTemp(nil); err == nil {
		t.Fatal("empty temp")
	}
}

func formatCPUStat(stat CPUStat) []byte {
	lines := []string{"aggregate " + formatCPU(stat.Aggregate)}
	for i, cpu := range stat.CPUs {
		lines = append(lines, fmt.Sprintf("cpu%d %s", i, formatCPU(cpu)))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func formatCPU(c CPU) string {
	return fmt.Sprintf("user=%d nice=%d system=%d idle=%d iowait=%d irq=%d softirq=%d steal=%d",
		c.User, c.Nice, c.System, c.Idle, c.IOWait, c.IRQ, c.SoftIRQ, c.Steal)
}

func formatMem(info MemInfo) []byte {
	return []byte(fmt.Sprintf("total=%d free=%d available=%d buffers=%d cached=%d\n",
		info.Total, info.Free, info.Available, info.Buffers, info.Cached))
}

func formatLoad(load Load) []byte {
	return []byte(fmt.Sprintf("one=%s five=%s fifteen=%s\n",
		strconv.FormatFloat(load.One, 'f', -1, 64),
		strconv.FormatFloat(load.Five, 'f', -1, 64),
		strconv.FormatFloat(load.Fifteen, 'f', -1, 64)))
}

func formatIfaces(ifaces []Iface) []byte {
	lines := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		lines = append(lines, fmt.Sprintf("name=%s rxBytes=%d rxPackets=%d rxErrs=%d txBytes=%d txPackets=%d txErrs=%d",
			iface.Name, iface.RxBytes, iface.RxPackets, iface.RxErrs, iface.TxBytes, iface.TxPackets, iface.TxErrs))
	}
	if len(lines) == 0 {
		return []byte("\n")
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}
