// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package smart

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	gossh "golang.org/x/crypto/ssh"
)

func TestNewRejectsIncompleteOptions(t *testing.T) {
	slots := ssh.NewSlots()
	runner := &fake.Runner{}
	if _, err := New(Options{Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux, Slots: slots, Runner: runner}); err == nil {
		t.Fatal("missing name accepted")
	}
	if _, err := New(Options{Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux, Runner: runner}); err == nil {
		t.Fatal("missing slots accepted")
	}
	if _, err := New(Options{Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: "plan9", Slots: slots, Runner: runner}); err == nil {
		t.Fatal("unknown profile accepted")
	}
	th := alert.Threshold{Warn: 50, Critical: 60}
	col, err := New(Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
		Slots: slots, Runner: runner, Temperature: &th,
	})
	if err != nil || col.temp == nil || col.temp.Warn != 50 {
		t.Fatalf("%v %+v", err, col)
	}
}

func TestCollectGuards(t *testing.T) {
	host := mustSigner(t)
	user := mustSigner(t)
	pin := gossh.FingerprintSHA256(host.PublicKey())
	clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))

	t.Run("cancelled context stores nothing", func(t *testing.T) {
		col, _ := newTestCollector(t, time.Hour, &fake.Runner{Key: host.PublicKey()})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("missing key is a problem", func(t *testing.T) {
		col, err := New(Options{
			Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: ssh.NewSlots(), Runner: &fake.Runner{Key: host.PublicKey()}, Clock: clk,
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
		col, err := New(Options{
			Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()}, Clock: clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "not pinned") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("unresolvable hostname is a problem", func(t *testing.T) {
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: pin})
		col, err := New(Options{
			Name: "pc", Address: "no-such-host.invalid", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()}, Clock: clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("cancel after the scan stores nothing", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		col, clk := newTestCollector(t, time.Hour, cancelAfterScan{cancel: cancel})
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v", err)
		}
		clk.Advance(30 * time.Minute)
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("empty scan output is a problem", func(t *testing.T) {
		col, _ := newTestCollector(t, time.Hour, emptyScan{})
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "no scan output") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("empty device list stores nothing", func(t *testing.T) {
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): []byte(`{"devices":[]}`),
		}}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil || find(res.Samples, model.MetricSmartHealthOK) != -1 {
			t.Fatalf("%v %+v", err, res)
		}
	})
}

func TestCollectDiskFailuresAndSamples(t *testing.T) {
	scan := []byte(`{"devices":[{"name":"/dev/sda","type":"ata"},{"name":"sda","type":"ata"},{"name":"/dev/sdb","type":"ata"}]}`)
	sda, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
	if err != nil {
		t.Fatal(err)
	}
	sdb, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sdb", "ata")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unsafe scan name is skipped and a later disk is still read", func(t *testing.T) {
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): scan,
			sda:                                    []byte(`{"smart_status":{"passed":false},"temperature":{"current":41},"power_on_time":{"hours":9}}`),
			sdb:                                    []byte(`{"device":{"name":"/dev/sdb","type":"ata"},"smart_status":{"passed":true}}`),
		}}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("%v %+v", err, res)
		}
		if findDisk(res.Samples, model.MetricSmartHealthOK, "/dev/sda") != 0 {
			t.Fatalf("health %+v", res.Samples)
		}
		if findDisk(res.Samples, model.MetricSmartTemperatureC, "/dev/sda") != 41 {
			t.Fatalf("temp %+v", res.Samples)
		}
		if findDisk(res.Samples, model.MetricSmartHealthOK, "/dev/sdb") != 1 {
			t.Fatalf("sdb %+v", res.Samples)
		}
		if len(res.Alerts) == 0 {
			t.Fatal("failed health did not alert")
		}
	})

	t.Run("per-disk command failure keeps the other disk", func(t *testing.T) {
		runner := &diskFailRunner{
			scan: []byte(`{"devices":[{"name":"/dev/sda","type":"ata"},{"name":"/dev/sdb","type":"ata"}]}`),
			fail: sda,
			out: map[string][]byte{
				sdb: []byte(`{"device":{"name":"/dev/sdb","type":"ata"},"smart_status":{"passed":true}}`),
			},
		}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "/dev/sda") {
			t.Fatalf("%v %+v", err, res)
		}
		if findDisk(res.Samples, model.MetricSmartHealthOK, "/dev/sdb") != 1 {
			t.Fatalf("sdb %+v", res.Samples)
		}
	})

	t.Run("malformed disk json is a problem", func(t *testing.T) {
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`),
			sda:                                    []byte("not-json\n"),
		}}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil || !strings.Contains(res.Problem.Error(), "/dev/sda") {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("empty disk command list is skipped", func(t *testing.T) {
		col, _ := newTestCollector(t, time.Hour, emptyDisk{
			scan: []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`),
		})
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil || find(res.Samples, model.MetricSmartHealthOK) != -1 {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("nvme fields become samples", func(t *testing.T) {
		nvme, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/nvme0", "nvme")
		if err != nil {
			t.Fatal(err)
		}
		body := []byte(`{"device":{"name":"/dev/nvme0","type":"nvme"},"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":1,"temperature":33,"available_spare":8,"available_spare_threshold":10,"percentage_used":2,"power_on_hours":4,"media_errors":3,"num_err_log_entries":5}}`)
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): []byte(`{"devices":[{"name":"/dev/nvme0","type":"nvme"}]}`),
			nvme:                                   body,
		}}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil {
			t.Fatalf("%v %v", err, res.Problem)
		}
		if find(res.Samples, model.MetricSmartCriticalWarning) != 1 || find(res.Samples, model.MetricSmartMediaErrors) != 3 {
			t.Fatalf("nvme %+v", res.Samples)
		}
		if find(res.Samples, model.MetricSmartAvailableSpare) != 8 || find(res.Samples, model.MetricSmartSpareThreshold) != 10 {
			t.Fatalf("spare %+v", res.Samples)
		}
		if find(res.Samples, model.MetricSmartPercentageUsed) != 2 || find(res.Samples, model.MetricSmartErrLogEntries) != 5 {
			t.Fatalf("wear %+v", res.Samples)
		}
	})
}

func TestCollectDeadlineMidLoop(t *testing.T) {
	scan := []byte(`{"devices":[{"name":"/dev/sda","type":"ata"},{"name":"/dev/sdb","type":"ata"}]}`)
	sda, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
	if err != nil {
		t.Fatal(err)
	}
	runner := &deadlineAfterScan{scan: scan, hang: sda}
	col, clk := newTestCollector(t, time.Hour, runner)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	res, err := col.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Problem == nil {
		t.Fatal("deadline produced no problem")
	}
	clk.Advance(30 * time.Minute)
	if _, err := col.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.scans < 2 {
		t.Fatalf("interval consumed after deadline, scans %d", runner.scans)
	}
}

func TestAlertRecoveriesAndTemperature(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	failed := parse.Disk{Name: "/dev/sda", HealthKnown: true, HealthPass: false}
	got := Alerts(nil, failed, now, "pc", nil)
	if len(got) != 1 || got[0].State != model.StateCritical || !strings.Contains(got[0].Name, "smart-health") {
		t.Fatalf("health %+v", got)
	}
	ok := failed
	ok.HealthPass = true
	got = Alerts(&failed, ok, now, "pc", nil)
	if len(got) != 1 || got[0].State != model.StateRecovered {
		t.Fatalf("health recover %+v", got)
	}

	warn := parse.Disk{Name: "", CriticalWarning: 1, CriticalWarningKnown: true}
	got = Alerts(nil, warn, now, "pc", nil)
	if len(got) != 1 || !strings.HasSuffix(got[0].Name, "/disk") {
		t.Fatalf("empty name %+v", got)
	}
	cleared := warn
	cleared.CriticalWarning = 0
	got = Alerts(&warn, cleared, now, "pc", nil)
	if len(got) != 1 || got[0].State != model.StateRecovered {
		t.Fatalf("warning recover %+v", got)
	}

	low := parse.Disk{Name: "/dev/nvme0", AvailableSpare: 5, AvailableSpareKnown: true, SpareThreshold: 10, SpareThresholdKnown: true}
	high := low
	high.AvailableSpare = 20
	got = Alerts(&low, high, now, "pc", nil)
	if len(got) != 1 || got[0].State != model.StateRecovered {
		t.Fatalf("spare recover %+v", got)
	}

	th := alert.Threshold{Warn: 50, Critical: 60}
	hot := parse.Disk{Name: "/dev/sda", Temperature: 61, TemperatureKnown: true}
	got = Alerts(nil, hot, now, "pc", &th)
	if len(got) != 1 || got[0].State != model.StateCritical || !strings.Contains(got[0].Message, "61") {
		t.Fatalf("temp %+v", got)
	}
	cool := hot
	cool.Temperature = 40
	got = Alerts(&hot, cool, now, "pc", &th)
	if len(got) != 1 || got[0].State != model.StateRecovered || !strings.Contains(got[0].Message, "recovered") {
		t.Fatalf("temp recover %+v", got)
	}
}

type cancelAfterScan struct {
	cancel context.CancelFunc
}

func (r cancelAfterScan) Run(_ context.Context, _ ssh.Dial, commands []string) (ssh.Result, error) {
	if len(commands) == 1 && strings.Contains(commands[0], "--scan-open") {
		r.cancel()
		return ssh.Result{Commands: []ssh.CommandResult{{
			Output: []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`),
		}}}, nil
	}
	return ssh.Result{Commands: []ssh.CommandResult{{
		Output: []byte(`{"device":{"name":"/dev/sda"},"smart_status":{"passed":true}}`),
	}}}, nil
}

type emptyScan struct{}

func (emptyScan) Run(context.Context, ssh.Dial, []string) (ssh.Result, error) {
	return ssh.Result{}, nil
}

type emptyDisk struct {
	scan []byte
}

func (r emptyDisk) Run(_ context.Context, _ ssh.Dial, commands []string) (ssh.Result, error) {
	if len(commands) == 1 && strings.Contains(commands[0], "--scan-open") {
		return ssh.Result{Commands: []ssh.CommandResult{{Output: r.scan}}}, nil
	}
	return ssh.Result{}, nil
}

type diskFailRunner struct {
	scan []byte
	fail string
	out  map[string][]byte
}

func (r *diskFailRunner) Run(_ context.Context, _ ssh.Dial, commands []string) (ssh.Result, error) {
	if len(commands) == 1 && strings.Contains(commands[0], "--scan-open") {
		return ssh.Result{Commands: []ssh.CommandResult{{Output: r.scan}}}, nil
	}
	if len(commands) == 1 && commands[0] == r.fail {
		return ssh.Result{}, errors.New("smartctl timed out")
	}
	var res ssh.Result
	for _, cmd := range commands {
		res.Commands = append(res.Commands, ssh.CommandResult{Output: r.out[cmd]})
	}
	return res, nil
}

type deadlineAfterScan struct {
	scan  []byte
	hang  string
	scans int
}

func (r *deadlineAfterScan) Run(ctx context.Context, _ ssh.Dial, commands []string) (ssh.Result, error) {
	if err := ctx.Err(); err != nil {
		return ssh.Result{}, err
	}
	if len(commands) == 1 && strings.Contains(commands[0], "--scan-open") {
		r.scans++
		return ssh.Result{Commands: []ssh.CommandResult{{Output: r.scan}}}, nil
	}
	if len(commands) == 1 && commands[0] == r.hang {
		<-ctx.Done()
		return ssh.Result{}, ctx.Err()
	}
	return ssh.Result{Commands: []ssh.CommandResult{{
		Output: []byte(`{"device":{"name":"/dev/sdb"},"smart_status":{"passed":true}}`),
	}}}, nil
}
