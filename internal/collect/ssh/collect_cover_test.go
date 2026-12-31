// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh_test

import (
	"context"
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

func TestNewRejectsIncompleteOptions(t *testing.T) {
	slots := ssh.NewSlots()
	runner := &fake.Runner{}
	if _, err := ssh.New(ssh.Options{Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux, Slots: slots, Runner: runner}); err == nil {
		t.Fatal("missing name accepted")
	}
	if _, err := ssh.New(ssh.Options{Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux, Runner: runner}); err == nil {
		t.Fatal("missing slots accepted")
	}
	if _, err := ssh.New(ssh.Options{Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: "plan9", Slots: slots, Runner: runner}); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestCollectProblems(t *testing.T) {
	host := signer(t)
	user := signer(t)
	pin := gossh.FingerprintSHA256(host.PublicKey())
	command, _, _, err := ssh.PollCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	t.Run("cancelled context stores nothing", func(t *testing.T) {
		col := mustCollector(t, host, user, pin, &fake.Runner{Key: host.PublicKey()}, ssh.ProfileLinux, now)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("missing key is a problem", func(t *testing.T) {
		slots := ssh.NewSlots()
		col, err := ssh.New(ssh.Options{
			Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()}, Clock: clock.NewFake(now),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "key is not loaded") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("missing pin is a problem", func(t *testing.T) {
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user})
		col, err := ssh.New(ssh.Options{
			Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()}, Clock: clock.NewFake(now),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "not pinned") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("runner error is a problem", func(t *testing.T) {
		runner := &fake.Runner{Key: host.PublicKey(), DialErr: errors.New("connection refused")}
		col := mustCollector(t, host, user, pin, runner, ssh.ProfileLinux, now)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "connection refused") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("cancel during the poll is returned", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := &cancelOnRun{cancel: cancel}
		col := mustCollector(t, host, user, pin, runner, ssh.ProfileLinux, now)
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("empty command list is a problem", func(t *testing.T) {
		col := mustCollector(t, host, user, pin, emptyRunner{}, ssh.ProfileLinux, now)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "no command output") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("permission denied is named", func(t *testing.T) {
		runner := &fake.Runner{
			Key:  host.PublicKey(),
			Out:  map[string][]byte{command: []byte("Permission denied\n")},
			Fail: map[string]error{command: errors.New("exit status 1")},
		}
		col := mustCollector(t, host, user, pin, runner, ssh.ProfileLinux, now)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "permission denied") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("unresolvable hostname is a problem", func(t *testing.T) {
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: pin})
		col, err := ssh.New(ssh.Options{
			Name: "pc", Address: "no-such-host.invalid", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()}, Clock: clock.NewFake(now),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("%v %+v", err, res)
		}
	})
}

func TestCollectPartialAndMacOS(t *testing.T) {
	t.Run("malformed load keeps the other linux samples", func(t *testing.T) {
		_, sections, _, err := ssh.PollCommand(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]string{
			"loadavg": "not-a-load\n",
			"stat":    "cpu  100 0 50 850 0 0 0 0\n",
			"meminfo": "MemTotal: 1000 kB\nMemAvailable: 400 kB\n",
			"netdev": "" +
				"Inter-|   Receive                                                |  Transmit\n" +
				" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
				"  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n",
			"df": "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n",
		}
		res := runCollect(t, ssh.ProfileLinux, batch(sections, body), nil)
		if res.Problem == nil {
			t.Fatal("malformed load was accepted")
		}
		if findSample(res.Samples, model.MetricMemUsedBytes, "") != float64((1000-400)*1024) {
			t.Fatalf("mem dropped %+v", res.Samples)
		}
		if hasSeries(res.Samples, model.MetricLoad1, "") {
			t.Fatalf("stored bad load %+v", res.Samples)
		}
	})

	t.Run("missing section is a problem", func(t *testing.T) {
		_, sections, _, err := ssh.PollCommand(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]string{
			"loadavg": "0.5 0.25 0.1 1/2 3\n",
			"stat":    "cpu  100 0 50 850 0 0 0 0\n",
			"meminfo": "MemTotal: 1000 kB\nMemAvailable: 400 kB\n",
			"netdev": "" +
				"Inter-|   Receive                                                |  Transmit\n" +
				" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
				"  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n",
		}
		var out strings.Builder
		for _, s := range sections {
			if s.Name == "df" {
				continue
			}
			out.WriteString(ssh.Marker(s.Name))
			out.WriteByte('\n')
			out.WriteString(body[s.Name])
		}
		res := runCollect(t, ssh.ProfileLinux, out.String(), nil)
		if res.Problem == nil || !strings.Contains(res.Problem.Error(), "missing df") {
			t.Fatalf("problem %v", res.Problem)
		}
	})

	t.Run("macos poll stores load memory disk and network", func(t *testing.T) {
		_, sections, _, err := ssh.PollCommand(ssh.ProfileMacOS)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]string{
			"sysctl": "8\n17179869184\n16384\n{ 1.25 0.5 0.25 }\n",
			"vmstat": "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               1000.\nPages speculative:                        40.\n",
			"df":     "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk1s1 2000 800 1000 45% /\n",
			"netstat": "" +
				"Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n" +
				"lo0        16384 <Link#1>                        100     0       1000      110     0       2000     0\n" +
				"en0        1500  <Link#6>    00:00:00:00:00:00  200     1       3000      150     2       4000     0\n",
		}
		res := runCollect(t, ssh.ProfileMacOS, batch(sections, body), nil)
		if res.Problem != nil {
			t.Fatal(res.Problem)
		}
		if findSample(res.Samples, model.MetricLoad1, "") != 1.25 {
			t.Fatalf("load %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricMemTotalBytes, "") != 17179869184 {
			t.Fatalf("mem %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricDiskFreeBytes, "/") != 1000*512 {
			t.Fatalf("disk %+v", res.Samples)
		}
		if findSample(res.Samples, model.MetricNetRxBytes, "en0") != 3000 {
			t.Fatalf("net %+v", res.Samples)
		}
		if hasSeries(res.Samples, model.MetricNetRxBytes, "lo0") {
			t.Fatal("stored loopback")
		}
	})

	t.Run("malformed macos sysctl keeps disk samples", func(t *testing.T) {
		_, sections, _, err := ssh.PollCommand(ssh.ProfileMacOS)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]string{
			"sysctl": "nope\n",
			"vmstat": "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               1000.\nPages speculative:                        40.\n",
			"df":     "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk1s1 2000 800 1000 45% /\n",
			"netstat": "" +
				"Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n" +
				"en0        1500  <Link#6>    00:00:00:00:00:00  200     1       3000      150     2       4000     0\n",
		}
		res := runCollect(t, ssh.ProfileMacOS, batch(sections, body), nil)
		if res.Problem == nil {
			t.Fatal("malformed sysctl was accepted")
		}
		if findSample(res.Samples, model.MetricDiskFreeBytes, "/") != 1000*512 {
			t.Fatalf("disk dropped %+v", res.Samples)
		}
	})

	t.Run("malformed windows cim is a problem", func(t *testing.T) {
		res := runCollect(t, ssh.ProfileWindows, "not-cim\n", nil)
		if res.Problem == nil {
			t.Fatal("malformed cim was accepted")
		}
	})

	t.Run("zero df block size is a problem", func(t *testing.T) {
		df := "Filesystem 0-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n"
		res := runCollect(t, ssh.ProfileLinux, linuxBatch(t, df, ""), nil)
		if res.Problem == nil {
			t.Fatal("zero block size was accepted")
		}
	})

	t.Run("counter wrap skips the rate", func(t *testing.T) {
		host := signer(t)
		user := signer(t)
		command, sections, _, err := ssh.PollCommand(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]string{
			"loadavg": "0.5 0.25 0.1 1/2 3\n",
			"stat":    "cpu  100 0 50 850 0 0 0 0\n",
			"meminfo": "MemTotal: 1000 kB\nMemAvailable: 400 kB\n",
			"netdev": "" +
				"Inter-|   Receive                                                |  Transmit\n" +
				" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
				"  eth0: 5000 1 0 0 0 0 0 0 6000 1 0 0 0 0 0 0\n",
			"df": "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n",
		}
		runner := &fake.Runner{Key: host.PublicKey(), Out: map[string][]byte{command: []byte(batch(sections, body))}}
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey())})
		clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		col, err := ssh.New(ssh.Options{
			Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: runner, Clock: clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		body["netdev"] = "" +
			"Inter-|   Receive                                                |  Transmit\n" +
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"  eth0: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n"
		runner.Out[command] = []byte(batch(sections, body))
		clk.Advance(time.Second)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil {
			t.Fatalf("%v %v", err, res.Problem)
		}
		if hasSeries(res.Samples, model.MetricNetRxBps, "eth0") {
			t.Fatalf("wrapped counter produced a rate %+v", res.Samples)
		}
	})
}

func mustCollector(t *testing.T, host, user gossh.Signer, pin string, runner ssh.Runner, profile string, now time.Time) *ssh.Collector {
	t.Helper()
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: pin})
	col, err := ssh.New(ssh.Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: profile,
		Slots: slots, Runner: runner, Clock: clock.NewFake(now),
	})
	if err != nil {
		t.Fatal(err)
	}
	return col
}

type cancelOnRun struct {
	cancel context.CancelFunc
}

func (r *cancelOnRun) Run(ctx context.Context, _ ssh.Dial, _ []string) (ssh.Result, error) {
	r.cancel()
	return ssh.Result{}, context.Canceled
}

type emptyRunner struct{}

func (emptyRunner) Run(context.Context, ssh.Dial, []string) (ssh.Result, error) {
	return ssh.Result{}, nil
}

var _ collect.Collector = (*ssh.Collector)(nil)
