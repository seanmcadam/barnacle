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
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		cmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda")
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
			Name: "pc", Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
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
		if len(res.Samples) != 0 || len(res.Alerts) != 0 {
			t.Fatalf("standby stored %+v %+v", res.Samples, res.Alerts)
		}
	})
}

func find(samples []model.Sample, name string) float64 {
	for _, sample := range samples {
		if sample.Series.Name == name {
			return sample.Value
		}
	}
	return -1
}

func readGolden(t *testing.T, name string) (string, []byte) {
	t.Helper()
	source, body, err := testutil.ReadInput(filepath.Join("..", "..", "parse", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return source, body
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
