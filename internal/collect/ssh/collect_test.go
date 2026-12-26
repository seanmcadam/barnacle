// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	gossh "golang.org/x/crypto/ssh"
)

func TestCollectLinux(t *testing.T) {
	host := signer(t)
	user := signer(t)
	command, sections, batched, err := ssh.PollCommand(ssh.ProfileLinux)
	if err != nil || !batched {
		t.Fatal(err)
	}
	body := map[string]string{
		"loadavg": "0.5 0.25 0.1 1/2 3\n",
		"stat":    "cpu  100 0 50 850 0 0 0 0\n",
		"meminfo": "MemTotal: 1000 kB\nMemAvailable: 400 kB\n",
		"netdev": "" +
			"Inter-|   Receive                                                |  Transmit\n" +
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n" +
			"    lo: 10 1 0 0 0 0 0 0 10 1 0 0 0 0 0 0\n",
		"df": "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\ntmpfs 10 0 10 0% /dev/shm\n",
	}
	runner := &fake.Runner{Key: host.PublicKey(), Out: map[string][]byte{command: []byte(batch(sections, body))}}
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey())})
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	col, err := ssh.New(ssh.Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
		Slots: slots, Runner: runner, Clock: clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Problem != nil {
		t.Fatal(res.Problem)
	}
	if findSample(res.Samples, model.MetricLoad1, "") != 0.5 {
		t.Fatalf("load %v", res.Samples)
	}
	if findSample(res.Samples, model.MetricMemUsedBytes, "") != float64((1000-400)*1024) {
		t.Fatalf("mem %+v", res.Samples)
	}
	if findSample(res.Samples, model.MetricDiskFreeBytes, "/") != 500*1024 {
		t.Fatalf("disk %+v", res.Samples)
	}
	if findSample(res.Samples, model.MetricNetRxBytes, "eth0") != 1000 {
		t.Fatalf("net %+v", res.Samples)
	}
	if hasSeries(res.Samples, model.MetricNetRxBytes, "lo") {
		t.Fatal("stored loopback")
	}
	if hasSeries(res.Samples, model.MetricDiskUsedBytes, "/dev/shm") {
		t.Fatal("stored tmpfs")
	}
	if hasSeries(res.Samples, model.MetricCPUPercent, "") {
		t.Fatal("cpu percent on the first poll")
	}

	body["stat"] = "cpu  200 0 100 900 0 0 0 0\n"
	body["netdev"] = "" +
		"Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"  eth0: 3000 1 0 0 0 0 0 0 4000 1 0 0 0 0 0 0\n"
	runner.Out[command] = []byte(batch(sections, body))
	clk.Advance(time.Second)
	res, err = col.Collect(context.Background())
	if err != nil || res.Problem != nil {
		t.Fatalf("%v %v", err, res.Problem)
	}
	pct := findSample(res.Samples, model.MetricCPUPercent, "")
	if pct < 74 || pct > 76 {
		t.Fatalf("cpu %v", pct)
	}
	if findSample(res.Samples, model.MetricNetRxBps, "eth0") != 2000 {
		t.Fatalf("rate %v", res.Samples)
	}
}

func TestCollectDiskBlockSize(t *testing.T) {
	const warn = "df: /run/user/1000/gvfs: Transport endpoint is not connected\n"
	cases := []struct {
		name string
		df   string
		free float64
		used float64
	}{
		{
			name: "1024-byte blocks",
			df:   "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n",
			free: 500 * 1024,
			used: 400 * 1024,
		},
		{
			name: "512-byte blocks",
			df:   "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk1s1 2000 800 1000 45% /\n",
			free: 1000 * 512,
			used: 800 * 512,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := runCollect(t, ssh.ProfileLinux, linuxBatch(t, tc.df, ""), nil)
			if res.Problem != nil {
				t.Fatal(res.Problem)
			}
			if got := findSample(res.Samples, model.MetricDiskFreeBytes, "/"); got != tc.free {
				t.Fatalf("free %v", got)
			}
			if got := findSample(res.Samples, model.MetricDiskUsedBytes, "/"); got != tc.used {
				t.Fatalf("used %v", got)
			}
		})
	}
	t.Run("stderr warning keeps disk memory and network", func(t *testing.T) {
		df := "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n" + warn
		mem := "MemTotal: 1000 kB\nMemAvailable: 400 kB\n" + warn
		res := runCollect(t, ssh.ProfileLinux, linuxBatch(t, df, mem), errors.New("Process exited with status 1: "+strings.TrimSpace(warn)))
		if res.Problem == nil || !strings.Contains(res.Problem.Error(), "Transport endpoint is not connected") {
			t.Fatalf("problem %v", res.Problem)
		}
		if findSample(res.Samples, model.MetricDiskFreeBytes, "/") != 500*1024 {
			t.Fatalf("disk %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricMemUsedBytes, "") != float64((1000-400)*1024) {
			t.Fatalf("mem %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricNetRxBytes, "eth0") != 1000 {
			t.Fatalf("net %+v", res.Samples)
		}
	})
}

func TestCollectMemAvailableExceedsTotal(t *testing.T) {
	res := runCollect(t, ssh.ProfileLinux, linuxBatch(t, "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n", "MemTotal: 1000 kB\nMemAvailable: 2000 kB\n"), nil)
	if res.Problem != nil {
		t.Fatal(res.Problem)
	}
	used, ok := lookupSample(res.Samples, model.MetricMemUsedBytes, "")
	if !ok || used != 0 {
		t.Fatalf("used %v ok %v", used, ok)
	}
	if findSample(res.Samples, model.MetricMemTotalBytes, "") != 1000*1024 {
		t.Fatalf("total %+v", res.Samples)
	}
	if findSample(res.Samples, model.MetricLoad1, "") != 0.5 {
		t.Fatalf("load dropped %+v", res.Samples)
	}
}

func TestCollectWindowsLoad(t *testing.T) {
	const rest = "mem.total_kb=16777216\nmem.free_kb=8388608\ndisk.id=C: disk.size=512000000000 disk.free=256000000000\nnet.id=Ethernet net.in=1000 net.out=2000\n"
	t.Run("null load keeps disk and memory", func(t *testing.T) {
		res := runCollect(t, ssh.ProfileWindows, "cpu.load=\n"+rest, nil)
		if res.Problem != nil {
			t.Fatal(res.Problem)
		}
		if hasSeries(res.Samples, model.MetricCPUPercent, "") {
			t.Fatalf("stored a missing cpu %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricDiskFreeBytes, "C:") != 256000000000 {
			t.Fatalf("disk %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricMemTotalBytes, "") != float64(16777216*1024) {
			t.Fatalf("mem %+v", res.Samples)
		}
	})
	t.Run("two processors are averaged", func(t *testing.T) {
		res := runCollect(t, ssh.ProfileWindows, "cpu.load=10\ncpu.load=90\n"+rest, nil)
		if res.Problem != nil {
			t.Fatal(res.Problem)
		}
		if findSample(res.Samples, model.MetricCPUPercent, "") != 50 {
			t.Fatalf("cpu %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricDiskFreeBytes, "C:") != 256000000000 {
			t.Fatalf("disk %+v", res.Samples)
		}
	})
	t.Run("empty disk size keeps cpu memory and the other disk", func(t *testing.T) {
		res := runCollect(t, ssh.ProfileWindows, "cpu.load=12\n"+rest+"disk.id=E: disk.size= disk.free=1\n", nil)
		if res.Problem != nil {
			t.Fatal(res.Problem)
		}
		if findSample(res.Samples, model.MetricCPUPercent, "") != 12 {
			t.Fatalf("cpu dropped %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricMemTotalBytes, "") != float64(16777216*1024) {
			t.Fatalf("mem dropped %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricDiskFreeBytes, "C:") != 256000000000 {
			t.Fatalf("disk dropped %+v", res.Samples)
		}
		if hasSeries(res.Samples, model.MetricDiskFreeBytes, "E:") {
			t.Fatalf("stored a disk with no size %+v", res.Samples)
		}
	})
}

func TestCollectLinuxLocalizedDF(t *testing.T) {
	command, _, _, err := ssh.PollCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(command, "df -P") || strings.Contains(command, "LC_ALL=") || strings.Contains(command, "df -Pk") {
		t.Fatalf("poll command changed: %s", command)
	}
	res := runCollect(t, ssh.ProfileLinux, linuxBatch(t, "Dateisystem 1024-Blöcke Benutzt Verfügbar Kapazität Eingehängt auf\n/dev/sda1 1000 400 500 45% /\n", ""), nil)
	if res.Problem != nil {
		t.Fatal(res.Problem)
	}
	if findSample(res.Samples, model.MetricDiskFreeBytes, "/") != 500*1024 {
		t.Fatalf("disk %+v", res.Samples)
	}
	if findSample(res.Samples, model.MetricMemUsedBytes, "") != float64((1000-400)*1024) {
		t.Fatalf("mem %+v", res.Samples)
	}
}

func runCollect(t *testing.T, profile, output string, cmdErr error) collect.Result {
	t.Helper()
	host := signer(t)
	user := signer(t)
	command, _, _, err := ssh.PollCommand(profile)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fake.Runner{
		Key:  host.PublicKey(),
		Out:  map[string][]byte{command: []byte(output)},
		Fail: map[string]error{command: cmdErr},
	}
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey())})
	col, err := ssh.New(ssh.Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: profile,
		Slots: slots, Runner: runner, Clock: clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func linuxBatch(t *testing.T, df, mem string) string {
	t.Helper()
	_, sections, batched, err := ssh.PollCommand(ssh.ProfileLinux)
	if err != nil || !batched {
		t.Fatal(err)
	}
	if mem == "" {
		mem = "MemTotal: 1000 kB\nMemAvailable: 400 kB\n"
	}
	body := map[string]string{
		"loadavg": "0.5 0.25 0.1 1/2 3\n",
		"stat":    "cpu  100 0 50 850 0 0 0 0\n",
		"meminfo": mem,
		"netdev": "" +
			"Inter-|   Receive                                                |  Transmit\n" +
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n",
		"df": df,
	}
	return batch(sections, body)
}

func signer(t *testing.T) gossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func batch(sections []ssh.Section, body map[string]string) string {
	var b strings.Builder
	for _, s := range sections {
		b.WriteString(ssh.Marker(s.Name))
		b.WriteByte('\n')
		b.WriteString(body[s.Name])
	}
	return b.String()
}

func findSample(samples []model.Sample, name, extra string) float64 {
	v, ok := lookupSample(samples, name, extra)
	if !ok {
		return -1
	}
	return v
}

func lookupSample(samples []model.Sample, name, extra string) (float64, bool) {
	for _, sample := range samples {
		if sample.Series.Name != name {
			continue
		}
		if extra != "" {
			matched := false
			for _, label := range sample.Series.Labels {
				if label.Value == extra {
					matched = true
				}
			}
			if !matched {
				continue
			}
		}
		return sample.Value, true
	}
	return 0, false
}

func hasSeries(samples []model.Sample, name, extra string) bool {
	return findSample(samples, name, extra) != -1
}

func TestCollectorNameAndIdentity(t *testing.T) {
	host := signer(t)
	slots := ssh.NewSlots()
	col, err := ssh.New(ssh.Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
		Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if col.Name() != "pc" || col.Identity() != "192.0.2.20" {
		t.Fatalf("name %q identity %q", col.Name(), col.Identity())
	}
}
