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
	"log"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/syslog"
	"github.com/seanmcadam/barnacle/internal/collect/trap"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/web"
	gossh "golang.org/x/crypto/ssh"
)

// engine applies a saved config to the collectors and receivers that are
// already running. The HTTP listen address, the storage path, authentication,
// and the syslog and trap sockets stay as they were at process start.
// Targets, checks, rules, and trap credentials are used on the next poll
// or the next packet.
type engine struct {
	sched  *collect.Scheduler
	recs   []listener
	store  storage.Store
	clk    clock.Clock
	logger *log.Logger
	slots  *ssh.Slots
	keys   keystore.KeyStore
	pinger ping.Pinger
	dialer snmp.Dialer
	runner ssh.Runner
	bound  config.Config
	listen string
	retain *retentionPolicy
}

func (rt *engine) Apply(ctx context.Context, cfg config.Config) (result web.ApplyResult, err error) {
	if err = ctx.Err(); err != nil {
		return web.ApplyResult{}, err
	}
	// Parse every SSH target before any live slot changes. planCollectors
	// can still fail after that parse; slots stay as they were until the
	// rest of the install succeeds.
	var prepared []ssh.Slot
	if rt.slots != nil {
		prepared, err = prepareSlots(cfg, rt.keys, rt.logger)
		if err != nil {
			return web.ApplyResult{}, err
		}
	}
	interval, cols, policies, n, planErr := planCollectors(cfg, rt.store, rt.clk, rt.logger, rt.pinger, rt.dialer, rt.slots, rt.runner)
	if planErr != nil {
		return web.ApplyResult{}, planErr
	}
	// Compile rules and retention before any live slot or scheduler change.
	// A later failure would otherwise restore SSH slots while leaving the
	// new collector plan in place.
	rules, err := compileRules(cfg.Rules)
	if err != nil {
		return web.ApplyResult{}, err
	}
	var metrics, events time.Duration
	if rt.retain != nil {
		metrics, events, err = cfg.RetentionDurations()
		if err != nil {
			return web.ApplyResult{}, err
		}
	}
	if rt.slots != nil {
		saved := captureSlots(rt.slots, prepared)
		publishSlots(rt.slots, prepared)
		defer func() {
			if err != nil {
				restoreSlots(rt.slots, saved)
			}
		}()
	}
	if err = rt.sched.Replace(cols, policies, interval, n); err != nil {
		return web.ApplyResult{}, err
	}
	rt.applyRules(cfg, rules)
	if rt.retain != nil {
		rt.retain.setDurations(metrics, events)
	}
	return restartNotes(rt.bound, rt.listen, cfg), nil
}

func (rt *engine) applyRules(cfg config.Config, rules []alert.Rule) {
	devices := trapDevices(cfg)
	sec := trapSecurity(cfg.Traps)
	for _, rec := range rt.recs {
		switch rec := rec.(type) {
		case *syslog.Receiver:
			rec.SetRules(rules)
		case *trap.Receiver:
			rec.SetRules(rules)
			rec.SetDevices(devices)
			rec.SetSecurity(sec)
		}
	}
}

// prepareSlots reads and parses every SSH target. It does not touch slots.
// A later target that fails leaves the caller free to keep the previous set.
func prepareSlots(cfg config.Config, ks keystore.KeyStore, logger *log.Logger) ([]ssh.Slot, error) {
	next := make([]ssh.Slot, 0, len(cfg.Targets))
	for _, target := range cfg.Targets {
		if target.SSH == nil {
			continue
		}
		pem, err := privatePEM(cfg, ks, target.SSH.KeyID)
		var signer gossh.Signer
		if err == nil {
			signer, err = gossh.ParsePrivateKey(pem)
			if err != nil {
				return nil, err
			}
		} else if !errors.Is(err, keystore.ErrNotFound) {
			return nil, err
		} else if logger != nil {
			logger.Printf("ssh key %s not loaded", target.SSH.KeyID)
		}
		next = append(next, ssh.Slot{
			Target: target.ScheduleName(),
			KeyID:  target.SSH.KeyID,
			Signer: signer,
			Pinned: target.SSH.HostKey,
		})
	}
	return next, nil
}

func publishSlots(slots *ssh.Slots, next []ssh.Slot) {
	keep := make(map[string]struct{}, len(next))
	for _, slot := range next {
		slots.Put(slot)
		keep[slot.Target] = struct{}{}
	}
	for _, name := range slots.Names() {
		if _, ok := keep[name]; !ok {
			slots.Delete(name)
		}
	}
}

type priorSlot struct {
	target string
	slot   ssh.Slot
	ok     bool
}

func captureSlots(slots *ssh.Slots, next []ssh.Slot) []priorSlot {
	saved := make([]priorSlot, 0, len(next))
	seen := make(map[string]struct{}, len(next))
	for _, slot := range next {
		old, ok := slots.Get(slot.Target)
		saved = append(saved, priorSlot{target: slot.Target, slot: old, ok: ok})
		seen[slot.Target] = struct{}{}
	}
	for _, name := range slots.Names() {
		if _, ok := seen[name]; ok {
			continue
		}
		old, ok := slots.Get(name)
		saved = append(saved, priorSlot{target: name, slot: old, ok: ok})
	}
	return saved
}

func restoreSlots(slots *ssh.Slots, saved []priorSlot) {
	for _, item := range saved {
		if item.ok {
			slots.Put(item.slot)
			continue
		}
		slots.Delete(item.target)
	}
}

func restartNotes(bound config.Config, listen string, cfg config.Config) web.ApplyResult {
	var notes []string
	if cfg.Listen != bound.Listen && cfg.Listen != listen {
		notes = append(notes, "listen address is saved and stays on the current socket until restart")
	}
	if cfg.StoragePath != bound.StoragePath {
		notes = append(notes, "storage path is saved and takes effect after restart")
	}
	if !sameAuth(cfg.Auth, bound.Auth) {
		notes = append(notes, "authentication is saved and takes effect after restart")
	}
	if cfg.Syslog.On() != bound.Syslog.On() || cfg.Syslog.UDP != bound.Syslog.UDP || cfg.Syslog.TCP != bound.Syslog.TCP {
		notes = append(notes, "syslog listen address is saved and takes effect after restart")
	}
	if cfg.Traps.On() != bound.Traps.On() || cfg.Traps.Listen != bound.Traps.Listen {
		notes = append(notes, "trap listen address is saved and takes effect after restart")
	}
	return web.ApplyResult{Restart: notes}
}

func sameAuth(a, b config.AuthConfig) bool {
	if a.Mode != b.Mode || len(a.Users) != len(b.Users) {
		return false
	}
	for i := range a.Users {
		if a.Users[i].Name != b.Users[i].Name || a.Users[i].PasswordHash != b.Users[i].PasswordHash {
			return false
		}
	}
	return true
}
