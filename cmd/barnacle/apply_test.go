// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"io"
	"log"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	sshfake "github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	gossh "golang.org/x/crypto/ssh"
)

func TestApplySSHSlotsStayUnchangedOnFailure(t *testing.T) {
	good, err := keystore.Generate("one")
	if err != nil {
		t.Fatal(err)
	}
	other, err := keystore.Generate("two")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.ParsePrivateKey(good.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a bad later key does not publish the earlier target", func(t *testing.T) {
		slots := liveSlots(signer)
		cfg := sshConfig(good.PrivatePEM, []byte("not-a-key"), "new-one", "new-two")
		rt := &engine{slots: slots, logger: log.New(io.Discard, "", 0)}
		if _, err := rt.Apply(context.Background(), cfg); err == nil {
			t.Fatal("expected an error")
		}
		assertSlot(t, slots, "one", "old-one", signer)
		assertSlot(t, slots, "two", "old-two", nil)
	})

	t.Run("a later install error rolls live slots back", func(t *testing.T) {
		slots := liveSlots(signer)
		cfg := sshConfig(good.PrivatePEM, other.PrivatePEM, "new-one", "new-two")
		cfg.Interval = "0s"
		cfg.Targets = append(cfg.Targets, sshTarget("three", "192.0.2.3", "a", "new-three"))
		rt := sshEngine(t, slots)
		if _, err := rt.Apply(context.Background(), cfg); err == nil {
			t.Fatal("expected an error")
		}
		assertSlot(t, slots, "one", "old-one", signer)
		assertSlot(t, slots, "two", "old-two", nil)
		if _, ok := slots.Get("three"); ok {
			t.Fatal("new target slot stayed live")
		}
	})

	t.Run("success publishes every target", func(t *testing.T) {
		slots := liveSlots(signer)
		cfg := sshConfig(good.PrivatePEM, other.PrivatePEM, "new-one", "new-two")
		rt := sshEngine(t, slots)
		if _, err := rt.Apply(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		one, ok := slots.Get("one")
		if !ok || one.Pinned != "new-one" || one.Signer == nil {
			t.Fatalf("one = %+v", one)
		}
		two, ok := slots.Get("two")
		if !ok || two.Pinned != "new-two" || two.Signer == nil {
			t.Fatalf("two = %+v", two)
		}
	})

	t.Run("removing an SSH target drops its live slot", func(t *testing.T) {
		slots := liveSlots(signer)
		cfg := sshConfig(good.PrivatePEM, other.PrivatePEM, "new-one", "new-two")
		cfg.Targets = cfg.Targets[:1]
		rt := sshEngine(t, slots)
		if _, err := rt.Apply(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		one, ok := slots.Get("one")
		if !ok || one.Pinned != "new-one" || one.Signer == nil {
			t.Fatalf("one = %+v", one)
		}
		if _, ok := slots.Get("two"); ok {
			t.Fatal("removed target slot stayed live")
		}
	})

	t.Run("a failed apply keeps a removed target's slot", func(t *testing.T) {
		slots := liveSlots(signer)
		cfg := sshConfig(good.PrivatePEM, other.PrivatePEM, "new-one", "new-two")
		cfg.Targets = cfg.Targets[:1]
		cfg.Interval = "0s"
		rt := sshEngine(t, slots)
		if _, err := rt.Apply(context.Background(), cfg); err == nil {
			t.Fatal("expected an error")
		}
		assertSlot(t, slots, "one", "old-one", signer)
		assertSlot(t, slots, "two", "old-two", nil)
	})
}

func TestApplyPrepareFailureLeavesSlotsAndScheduler(t *testing.T) {
	good, err := keystore.Generate("one")
	if err != nil {
		t.Fatal(err)
	}
	other, err := keystore.Generate("two")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.ParsePrivateKey(good.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}

	failing := func(t *testing.T, mutate func(*config.Config)) {
		t.Helper()
		slots := liveSlots(signer)
		rt := sshEngine(t, slots)
		pinger := rt.pinger.(*canned.Pinger)
		retain, err := newRetentionPolicy(config.Default())
		if err != nil {
			t.Fatal(err)
		}
		rt.retain = retain
		beforeMetrics, beforeEvents := retain.get()

		cfg := sshConfig(good.PrivatePEM, other.PrivatePEM, "new-one", "new-two")
		cfg.Targets = append(cfg.Targets, sshTarget("three", "192.0.2.3", "a", "new-three"))
		mutate(&cfg)
		if _, err := rt.Apply(context.Background(), cfg); err == nil {
			t.Fatal("expected an error")
		}
		assertSlot(t, slots, "one", "old-one", signer)
		assertSlot(t, slots, "two", "old-two", nil)
		if _, ok := slots.Get("three"); ok {
			t.Fatal("new target slot stayed live")
		}
		if err := rt.sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		for _, spec := range pinger.Specs {
			if spec.Address == "192.0.2.3" {
				t.Fatal("scheduler ran the unpublished collector plan")
			}
		}
		metrics, events := retain.get()
		if metrics != beforeMetrics || events != beforeEvents {
			t.Fatalf("retention changed to %s %s", metrics, events)
		}
	}

	t.Run("an invalid rule does not publish slots or replace collectors", func(t *testing.T) {
		failing(t, func(cfg *config.Config) {
			cfg.Rules = []config.Rule{{Name: "bad", Message: "["}}
		})
	})
	t.Run("invalid retention does not publish slots or replace collectors", func(t *testing.T) {
		failing(t, func(cfg *config.Config) {
			cfg.Retention.Metrics = "nope"
		})
	})
}

func liveSlots(signer gossh.Signer) *ssh.Slots {
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "one", KeyID: "a", Signer: signer, Pinned: "old-one"})
	slots.Put(ssh.Slot{Target: "two", KeyID: "b", Signer: nil, Pinned: "old-two"})
	return slots
}

func assertSlot(t *testing.T, slots *ssh.Slots, target, pin string, signer gossh.Signer) {
	t.Helper()
	got, ok := slots.Get(target)
	if !ok || got.Pinned != pin || got.Signer != signer {
		t.Fatalf("%s slot = %+v ok=%v", target, got, ok)
	}
}

func sshConfig(a, b []byte, pinA, pinB string) config.Config {
	cfg := config.Default()
	cfg.KeyStore.Mode = config.ModeInline
	cfg.KeyStore.InlineAck = true
	cfg.KeyStore.Keys = []config.KeyRef{
		{ID: "a", PrivateKey: string(a)},
		{ID: "b", PrivateKey: string(b)},
	}
	cfg.Targets = []config.Target{
		sshTarget("one", "192.0.2.1", "a", pinA),
		sshTarget("two", "192.0.2.2", "b", pinB),
	}
	return cfg
}

func sshTarget(name, addr, key, pin string) config.Target {
	return config.Target{
		Name: name, Address: addr,
		SSH: &config.SSH{
			User: "ops", Port: 22, KeyID: key, Profile: config.ProfileLinux,
			HostKey: pin, Timeout: "10s",
		},
	}
}

func sshEngine(t *testing.T, slots *ssh.Slots) *engine {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	base := sshConfig([]byte("unused"), []byte("unused"), "old-one", "old-two")
	base.KeyStore.Keys = []config.KeyRef{{ID: "a"}, {ID: "b"}}
	clk := clock.NewFake(time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
	runner := &sshfake.Runner{}
	sched, err := buildSchedulerWith(base, store, clk, nil, &canned.Pinger{}, nil, slots, runner)
	if err != nil {
		t.Fatal(err)
	}
	return &engine{
		sched:  sched,
		store:  store,
		clk:    clk,
		slots:  slots,
		pinger: &canned.Pinger{},
		runner: runner,
		logger: log.New(io.Discard, "", 0),
	}
}
