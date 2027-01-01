// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package smart

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/testutil"
	gossh "golang.org/x/crypto/ssh"
)

func TestReallocatedIncreases(t *testing.T) {
	t.Run("Reallocated_Sector_Ct higher than the previous sample fires", func(t *testing.T) {
		prev := parse.Disk{Name: "/dev/sda", Reallocated: 1, ReallocatedKnown: true, HealthKnown: true, HealthPass: true}
		cur := prev
		cur.Reallocated = 2
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		alerts := Alerts(&prev, cur, now, "pc", nil)
		if len(alerts) != 1 {
			t.Fatalf("%+v", alerts)
		}
		al := alerts[0]
		if al.State != model.StateCritical || al.Target != "pc" || !strings.Contains(al.Name, "reallocated") {
			t.Fatalf("%+v", al)
		}
		if !strings.Contains(al.Message, "Reallocated_Sector_Ct") || !strings.Contains(al.Message, "1") || !strings.Contains(al.Message, "2") {
			t.Fatalf("message %q", al.Message)
		}
		same := Alerts(&cur, cur, now, "pc", nil)
		if len(same) != 0 {
			t.Fatalf("repeat %+v", same)
		}
	})
}

func TestNVMeAlertConditions(t *testing.T) {
	t.Run("critical_warning nonzero fires; available_spare under threshold fires; failed self-test fires", func(t *testing.T) {
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		warn := parse.Disk{Name: "/dev/nvme0", CriticalWarning: 1, CriticalWarningKnown: true}
		got := Alerts(nil, warn, now, "pc", nil)
		if len(got) != 1 || got[0].State != model.StateCritical || !strings.Contains(got[0].Message, "critical_warning") {
			t.Fatalf("warning %+v", got)
		}
		spare := parse.Disk{Name: "/dev/nvme0", AvailableSpare: 5, AvailableSpareKnown: true, SpareThreshold: 10, SpareThresholdKnown: true}
		got = Alerts(nil, spare, now, "pc", nil)
		if len(got) != 1 || !strings.Contains(got[0].Message, "available spare") || got[0].State != model.StateCritical {
			t.Fatalf("spare %+v", got)
		}
		self := parse.Disk{Name: "/dev/nvme0", SelfTestKnown: true, SelfTestPass: false}
		got = Alerts(nil, self, now, "pc", nil)
		if len(got) != 1 || !strings.Contains(got[0].Message, "self-test") || got[0].State != model.StateCritical {
			t.Fatalf("self %+v", got)
		}
		ok := self
		ok.SelfTestPass = true
		got = Alerts(&self, ok, now, "pc", nil)
		if len(got) != 1 || got[0].State != model.StateRecovered {
			t.Fatalf("recovered %+v", got)
		}
	})
}

func TestStandbySkips(t *testing.T) {
	disk := parse.Disk{Name: "/dev/sda", Skipped: "standby", HealthKnown: false}
	if alerts := Alerts(nil, disk, time.Now(), "pc", nil); len(alerts) != 0 {
		t.Fatalf("%+v", alerts)
	}
}

func TestSmartArgv(t *testing.T) {
	t.Run("the argv includes -n standby and -j", func(t *testing.T) {
		cmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(cmd, "-j") || !strings.Contains(cmd, "-n standby") {
			t.Fatalf("command %s", cmd)
		}
		if !strings.Contains(ssh.SmartVersionCommand(ssh.ProfileLinux), "sudo -n") {
			t.Fatal(ssh.SmartVersionCommand(ssh.ProfileLinux))
		}
		host := mustSigner(t)
		user := mustSigner(t)
		_, ata := readGolden(t, "smart-ata.input")
		scan := []byte(`{"devices":[{"name":"/dev/sda","type":"ata","protocol":"ATA"}]}`)
		scanCmd := ssh.SmartScanCommand(ssh.ProfileLinux)
		runner := &fake.Runner{Key: host.PublicKey(), Out: map[string][]byte{
			scanCmd: scan,
			cmd:     ata,
		}}
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey())})
		clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		col, err := New(Options{
			Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
			Interval: time.Millisecond, Slots: slots, Runner: runner, Clock: clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil {
			t.Fatalf("%v %v", err, res.Problem)
		}
		saw := false
		for _, call := range runner.Calls {
			if strings.Contains(call, "-n standby") && strings.Contains(call, "-j") {
				saw = true
			}
		}
		if !saw {
			t.Fatalf("calls %q", runner.Calls)
		}
		if find(res.Samples, model.MetricSmartHealthOK) != 1 || find(res.Samples, model.MetricSmartReallocated) != 0 {
			t.Fatalf("samples %+v", res.Samples)
		}
		standby := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"power_mode":"STANDBY"}`)
		runner.Out[cmd] = standby
		clk.Advance(time.Second)
		res, err = col.Collect(context.Background())
		if err != nil || res.Problem != nil {
			t.Fatalf("standby %v %v", err, res.Problem)
		}
		if find(res.Samples, model.MetricSmartHealthOK) != -1 || len(res.Alerts) != 0 {
			t.Fatalf("standby stored %+v %+v", res.Samples, res.Alerts)
		}
	})
}

func TestFailedPollDoesNotConsumeInterval(t *testing.T) {
	hour := time.Hour
	start := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	t.Run("a runner error does not start the interval", func(t *testing.T) {
		runner := &fake.Runner{DialErr: errors.New("dial tcp: connection refused")}
		col, clk := newTestCollector(t, hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("first %v %+v", err, res.Problem)
		}
		if len(runner.Calls) != 1 {
			t.Fatalf("calls %d", len(runner.Calls))
		}
		clk.Advance(30 * time.Minute)
		res, err = col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("retry %v %+v", err, res.Problem)
		}
		if len(runner.Calls) != 2 {
			t.Fatalf("interval consumed, calls %q", runner.Calls)
		}
	})

	t.Run("a failed scan does not start the interval", func(t *testing.T) {
		scanCmd := ssh.SmartScanCommand(ssh.ProfileLinux)
		runner := &fake.Runner{Out: map[string][]byte{scanCmd: []byte("not json\n")}}
		col, clk := newTestCollector(t, hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("first %v %+v", err, res.Problem)
		}
		clk.Advance(30 * time.Minute)
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(runner.Calls) != 2 {
			t.Fatalf("interval consumed, calls %d", len(runner.Calls))
		}
	})

	t.Run("context cancellation does not start the interval", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := &cancelRunner{cancel: cancel}
		col, clk := newTestCollector(t, hour, runner)
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("first %v", err)
		}
		clk.Advance(30 * time.Minute)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil {
			t.Fatalf("retry %v %+v", err, res.Problem)
		}
		if runner.calls < 2 {
			t.Fatalf("interval consumed, calls %d", runner.calls)
		}
	})

	t.Run("cancellation during a disk read does not start the interval", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		runner := &cancelRunner{cancel: cancel, afterScan: true}
		col, clk := newTestCollector(t, hour, runner)
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("first %v", err)
		}
		if runner.calls != 2 {
			t.Fatalf("calls before retry %d", runner.calls)
		}
		clk.Advance(30 * time.Minute)
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if runner.calls < 3 {
			t.Fatalf("interval consumed, calls %d", runner.calls)
		}
	})

	t.Run("a per-disk timeout still reads the remaining disks", func(t *testing.T) {
		scan := []byte(`{"devices":[{"name":"/dev/sda","type":"ata"},{"name":"/dev/sdb","type":"ata"},{"name":"/dev/sdc","type":"ata"}]}`)
		sda, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
		if err != nil {
			t.Fatal(err)
		}
		sdb, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sdb", "ata")
		if err != nil {
			t.Fatal(err)
		}
		sdc, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sdc", "ata")
		if err != nil {
			t.Fatal(err)
		}
		disk := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
		runner := &hangDiskRunner{
			scan: scan,
			hang: sdb,
			out: map[string][]byte{
				sda: disk,
				sdc: []byte(`{"device":{"name":"/dev/sdc","type":"ata"},"smart_status":{"passed":true}}`),
			},
		}
		col, clk := newTestCollector(t, hour, runner)
		col.timeout = 40 * time.Millisecond
		res, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.Problem == nil || !strings.Contains(res.Problem.Error(), "/dev/sdb") {
			t.Fatalf("problem %+v", res.Problem)
		}
		if !sawCall(runner.calls, sda) || !sawCall(runner.calls, sdc) {
			t.Fatalf("remaining disks skipped, calls %q", runner.calls)
		}
		if findDisk(res.Samples, model.MetricSmartHealthOK, "/dev/sda") != 1 || findDisk(res.Samples, model.MetricSmartHealthOK, "/dev/sdc") != 1 {
			t.Fatalf("samples %+v", res.Samples)
		}
		done := len(runner.calls)
		clk.Advance(30 * time.Minute)
		res, err = col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(runner.calls) != done {
			t.Fatalf("finished poll retried early, calls %q", runner.calls)
		}
		if len(res.Samples) != 0 {
			t.Fatalf("interval skip stored %+v", res.Samples)
		}
	})

	t.Run("a successful poll still waits for the interval", func(t *testing.T) {
		scan := []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`)
		cmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
		if err != nil {
			t.Fatal(err)
		}
		disk := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): scan,
			cmd:                                    disk,
		}}
		col, clk := newTestCollector(t, hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil || find(res.Samples, model.MetricSmartHealthOK) != 1 {
			t.Fatalf("first %v %+v %+v", err, res.Problem, res.Samples)
		}
		done := len(runner.Calls)
		clk.Advance(30 * time.Minute)
		res, err = col.Collect(context.Background())
		if err != nil || res.Problem != nil || len(res.Samples) != 0 || len(runner.Calls) != done {
			t.Fatalf("early %+v calls %d samples %d", res.Problem, len(runner.Calls), len(res.Samples))
		}
		clk.Set(start.Add(hour))
		res, err = col.Collect(context.Background())
		if err != nil || res.Problem != nil || len(runner.Calls) <= done {
			t.Fatalf("due %v calls %d", err, len(runner.Calls))
		}
	})
}

func TestScanDeviceType(t *testing.T) {
	t.Run("the poll keeps the scan device type and still omits -d when type is empty", func(t *testing.T) {
		satCmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sdb", "sat")
		if err != nil {
			t.Fatal(err)
		}
		plainCmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "")
		if err != nil {
			t.Fatal(err)
		}
		disk := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): []byte(`{"devices":[{"name":"/dev/sdb","type":"sat"},{"name":"/dev/sda"}]}`),
			satCmd:                                 disk,
			plainCmd:                               disk,
		}}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil {
			t.Fatalf("%v %v", err, res.Problem)
		}
		var sawSat, sawPlain bool
		for _, call := range runner.Calls {
			if call == satCmd {
				sawSat = true
			}
			if call == plainCmd {
				sawPlain = true
			}
		}
		if !sawSat || !sawPlain {
			t.Fatalf("calls %q", runner.Calls)
		}
	})

	t.Run("an unsafe device type is not sent", func(t *testing.T) {
		runner := &fake.Runner{Out: map[string][]byte{
			ssh.SmartScanCommand(ssh.ProfileLinux): []byte(`{"devices":[{"name":"/dev/sda","type":"sat;id"}]}`),
		}}
		col, _ := newTestCollector(t, time.Hour, runner)
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem == nil {
			t.Fatalf("%v %+v", err, res.Problem)
		}
		for _, call := range runner.Calls {
			if strings.Contains(call, "-d ") || strings.Contains(call, "sat;id") {
				t.Fatalf("sent %s", call)
			}
		}
	})
}

func TestInProgressSelfTestDoesNotAlert(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	t.Run("an in-progress self-test does not raise smart-self-test", func(t *testing.T) {
		disk := mustParse(t, `{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_self_test_log":{"standard":{"table":[{"status":{"value":15,"string":"Self-test routine in progress"}}]}}}`)
		if disk.SelfTestKnown {
			t.Fatalf("known %+v", disk)
		}
		if alerts := Alerts(nil, disk, now, "pc", nil); len(alerts) != 0 {
			t.Fatalf("alert %+v", alerts)
		}
		passed := mustParse(t, `{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_self_test_log":{"standard":{"table":[{"status":{"value":15,"string":"Self-test routine in progress"}},{"status":{"value":0,"string":"Completed without error","passed":true}}]}}}`)
		if !passed.SelfTestPass {
			t.Fatalf("older pass %+v", passed)
		}
		if alerts := Alerts(nil, passed, now, "pc", nil); len(alerts) != 0 {
			t.Fatalf("pass alert %+v", alerts)
		}
	})

	t.Run("a completed self-test failure still raises smart-self-test", func(t *testing.T) {
		disk := mustParse(t, `{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_self_test_log":{"standard":{"table":[{"status":{"value":7,"string":"Completed: read failure","passed":false}}]}}}`)
		alerts := Alerts(nil, disk, now, "pc", nil)
		if len(alerts) != 1 || alerts[0].State != model.StateCritical || !strings.Contains(alerts[0].Name, "smart-self-test") {
			t.Fatalf("%+v", alerts)
		}
		older := mustParse(t, `{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_self_test_log":{"standard":{"table":[{"status":{"value":15,"string":"Self-test routine in progress"}},{"status":{"value":7,"string":"Completed: read failure","passed":false}}]}}}`)
		alerts = Alerts(nil, older, now, "pc", nil)
		if len(alerts) != 1 || alerts[0].State != model.StateCritical {
			t.Fatalf("older %+v", alerts)
		}
	})
}

func mustParse(t *testing.T, body string) parse.Disk {
	t.Helper()
	disk, err := parse.ParseSmartctl([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return disk
}

// cancelRunner fails the first poll with a canceled context, then serves an empty scan.
type cancelRunner struct {
	calls     int
	cancel    context.CancelFunc
	afterScan bool
}

func (r *cancelRunner) Run(ctx context.Context, _ ssh.Dial, commands []string) (ssh.Result, error) {
	r.calls++
	scan := len(commands) == 1 && strings.Contains(commands[0], "--scan-open")
	if scan && r.calls == 1 && !r.afterScan {
		r.cancel()
		return ssh.Result{}, context.Canceled
	}
	if scan {
		body := []byte(`{"devices":[]}`)
		if r.afterScan && r.calls == 1 {
			body = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`)
		}
		return ssh.Result{Commands: []ssh.CommandResult{{Output: body}}}, nil
	}
	if r.afterScan && r.calls == 2 {
		r.cancel()
		if err := ctx.Err(); err != nil {
			return ssh.Result{}, err
		}
		return ssh.Result{}, context.Canceled
	}
	return ssh.Result{Commands: []ssh.CommandResult{{
		Output: []byte(`{"device":{"name":"/dev/sda"},"smart_status":{"passed":true}}`),
	}}}, nil
}

func newTestCollector(t *testing.T, interval time.Duration, runner ssh.Runner) (*Collector, *clock.Fake) {
	t.Helper()
	host := mustSigner(t)
	if fr, ok := runner.(*fake.Runner); ok && fr.Key == nil {
		fr.Key = host.PublicKey()
	}
	user := mustSigner(t)
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "pc", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey())})
	clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	col, err := New(Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
		Interval: interval, Slots: slots, Runner: runner, Clock: clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	return col, clk
}

func find(samples []model.Sample, name string) float64 {
	for _, sample := range samples {
		if sample.Series.Name == name {
			return sample.Value
		}
	}
	return -1
}

func findDisk(samples []model.Sample, name, disk string) float64 {
	for _, sample := range samples {
		if sample.Series.Name != name {
			continue
		}
		for _, label := range sample.Series.Labels {
			if label.Name == model.LabelDisk && label.Value == disk {
				return sample.Value
			}
		}
	}
	return -1
}

func sawCall(calls []string, want string) bool {
	for _, call := range calls {
		if call == want {
			return true
		}
	}
	return false
}

// hangDiskRunner serves a scan and canned disks. The hang command waits
// until the caller's context ends, which is how a stuck smartctl looks.
type hangDiskRunner struct {
	scan  []byte
	hang  string
	out   map[string][]byte
	calls []string
}

func (r *hangDiskRunner) Run(ctx context.Context, _ ssh.Dial, commands []string) (ssh.Result, error) {
	if err := ctx.Err(); err != nil {
		return ssh.Result{}, err
	}
	r.calls = append(r.calls, commands...)
	if len(commands) == 1 && strings.Contains(commands[0], "--scan-open") {
		return ssh.Result{Commands: []ssh.CommandResult{{Output: r.scan}}}, nil
	}
	if len(commands) == 1 && commands[0] == r.hang {
		<-ctx.Done()
		return ssh.Result{}, ctx.Err()
	}
	var res ssh.Result
	for _, cmd := range commands {
		out, ok := r.out[cmd]
		if !ok {
			return ssh.Result{}, errors.New("smart: unexpected command")
		}
		res.Commands = append(res.Commands, ssh.CommandResult{Output: out})
	}
	return res, nil
}

func readGolden(t *testing.T, name string) (string, []byte) {
	t.Helper()
	source, body, err := testutil.ReadInput(filepath.Join("..", "..", "parse", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return source, body
}

func TestTempLevelAndIdentity(t *testing.T) {
	th := alert.Threshold{Warn: 50, Critical: 60}
	if tempLevel(40, th) != alert.LevelOK || tempLevel(50, th) != alert.LevelWarn || tempLevel(60, th) != alert.LevelCritical {
		t.Fatal("tempLevel")
	}
	slots := ssh.NewSlots()
	col, err := New(Options{
		Name: "pc", Address: "192.0.2.20", User: "barnacle", Profile: ssh.ProfileLinux,
		Slots: slots, Runner: &fake.Runner{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if col.Name() != "pc" || col.Identity() != "192.0.2.20" {
		t.Fatalf("name %q identity %q", col.Name(), col.Identity())
	}
}

func mustSigner(t *testing.T) gossh.Signer {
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
