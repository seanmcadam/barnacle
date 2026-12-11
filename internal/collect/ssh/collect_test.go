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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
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
		Name: "pc", Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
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
		return sample.Value
	}
	return -1
}

func hasSeries(samples []model.Sample, name, extra string) bool {
	return findSample(samples, name, extra) != -1
}
