// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"strings"
	"testing"
)

func TestParseCIMNullAndMultiCPU(t *testing.T) {
	const rest = "mem.total_kb=16777216\nmem.free_kb=8388608\ndisk.id=C: disk.size=512000000000 disk.free=256000000000\nnet.id=Ethernet net.in=1000 net.out=2000\n"
	cases := []struct {
		name    string
		cpu     string
		known   bool
		percent float64
	}{
		{name: "null load", cpu: "cpu.load=\n", known: false},
		{name: "null word", cpu: "cpu.load=null\n", known: false},
		{name: "two processors", cpu: "cpu.load=10\ncpu.load=90\n", known: true, percent: 50},
		{name: "two values on one line", cpu: "cpu.load=10 90\n", known: true, percent: 50},
		{name: "null ignored in the average", cpu: "cpu.load=\ncpu.load=10\ncpu.load=30\n", known: true, percent: 20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cim, err := ParseCIM([]byte(tc.cpu + rest))
			if err != nil {
				t.Fatal(err)
			}
			if cim.CPUKnown != tc.known || cim.CPUPercent != tc.percent {
				t.Fatalf("cpu known=%v percent=%v", cim.CPUKnown, cim.CPUPercent)
			}
			if cim.MemTotal != 16777216*1024 || len(cim.Disks) != 1 || cim.Disks[0].ID != "C:" || cim.Disks[0].Free != 256000000000 {
				t.Fatalf("rest dropped %+v", cim)
			}
			if len(cim.Nets) != 1 || cim.Nets[0].RxPerSec != 1000 {
				t.Fatalf("net %+v", cim.Nets)
			}
		})
	}
}

func TestParseCIMRejectsBadCPU(t *testing.T) {
	const rest = "mem.total_kb=1000\nmem.free_kb=100\ndisk.id=C: disk.size=10 disk.free=1\n"
	for _, cpu := range []string{"cpu.load=nope\n", "cpu.load=101\n", ""} {
		_, err := ParseCIM([]byte(cpu + rest))
		if err == nil {
			t.Fatalf("accepted %q", cpu)
		}
		if cpu == "" && !strings.Contains(err.Error(), "missing") {
			t.Fatalf("err %v", err)
		}
	}
}
