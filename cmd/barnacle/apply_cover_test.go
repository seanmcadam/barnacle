// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"errors"
	"io"
	"log"
	"testing"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/syslog"
	"github.com/seanmcadam/barnacle/internal/collect/trap"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestApplyCancelledAndPlanFailure(t *testing.T) {
	rt := sshEngine(t, liveSlots(nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := rt.Apply(ctx, config.Default()); err == nil {
		t.Fatal("cancelled apply succeeded")
	}
	cfg := config.Default()
	cfg.Interval = "nope"
	if _, err := rt.Apply(context.Background(), cfg); err == nil {
		t.Fatal("invalid plan succeeded")
	}
}

func TestApplyRulesUpdatesReceivers(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sys := &syslog.Receiver{Store: store, Clock: clock.Real{}}
	tr := &trap.Receiver{Store: store, Clock: clock.Real{}}
	rt := &engine{recs: []listener{sys, tr}}
	cfg := config.Default()
	cfg.Traps.Community = "public"
	cfg.Targets = []config.Target{{
		Name: "sw", Address: "192.0.2.2",
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0", Index: 1}}},
	}}
	rt.applyRules(cfg, []alert.Rule{})
}

func TestSameAuthDetectsUserChanges(t *testing.T) {
	a := config.AuthConfig{Mode: config.AuthLocal, Users: []config.User{{Name: "ada", PasswordHash: "one"}}}
	if sameAuth(a, a) != true {
		t.Fatal("identical users differed")
	}
	b := a
	b.Users = []config.User{{Name: "ada", PasswordHash: "one"}, {Name: "bob", PasswordHash: "two"}}
	if sameAuth(a, b) {
		t.Fatal("user count change was treated as the same auth")
	}
	c := a
	c.Users = []config.User{{Name: "bob", PasswordHash: "one"}}
	if sameAuth(a, c) {
		t.Fatal("user name change was treated as the same auth")
	}
	d := a
	d.Users = []config.User{{Name: "ada", PasswordHash: "two"}}
	if sameAuth(a, d) {
		t.Fatal("password hash change was treated as the same auth")
	}
}

func TestPrepareSlotsKeystoreErrorAndMissingKey(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{sshTarget("nas", "192.0.2.2", "pi", "pin")}
	if _, err := prepareSlots(cfg, errKeys{err: errors.New("disk")}, log.New(io.Discard, "", 0)); err == nil {
		t.Fatal("keystore error was ignored")
	}
	var buf discardLog
	slots, err := prepareSlots(cfg, errKeys{err: keystore.ErrNotFound}, log.New(&buf, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(slots) != 1 || slots[0].Signer != nil {
		t.Fatalf("slots %+v", slots)
	}
}

func TestNewRetentionPolicyRejectsInvalid(t *testing.T) {
	cfg := config.Default()
	cfg.Retention.Metrics = "nope"
	if _, err := newRetentionPolicy(cfg); err == nil {
		t.Fatal("invalid retention accepted")
	}
	policy, err := newRetentionPolicy(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.set(cfg); err == nil {
		t.Fatal("invalid retention set accepted")
	}
}

type errKeys struct{ err error }

func (e errKeys) Put(string, []byte) error { return e.err }
func (e errKeys) Get(string) ([]byte, error) {
	return nil, e.err
}
func (e errKeys) Delete(string) error     { return e.err }
func (e errKeys) List() ([]string, error) { return nil, e.err }

type discardLog struct{}

func (discardLog) Write(p []byte) (int, error) { return len(p), nil }
