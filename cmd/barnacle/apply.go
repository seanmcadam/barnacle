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

// runtime applies a saved config to the collectors and receivers that are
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
}

func (rt *engine) Apply(ctx context.Context, cfg config.Config) (web.ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return web.ApplyResult{}, err
	}
	if err := refreshSlots(cfg, rt.keys, rt.slots, rt.logger); err != nil {
		return web.ApplyResult{}, err
	}
	interval, cols, policies, n, err := planCollectors(cfg, rt.store, rt.clk, rt.logger, rt.pinger, rt.dialer, rt.slots, rt.runner)
	if err != nil {
		return web.ApplyResult{}, err
	}
	if err := rt.sched.Replace(cols, policies, interval, n); err != nil {
		return web.ApplyResult{}, err
	}
	if err := rt.retune(cfg); err != nil {
		return web.ApplyResult{}, err
	}
	return restartNotes(rt.bound, rt.listen, cfg), nil
}

func (rt *engine) retune(cfg config.Config) error {
	rules, err := compileRules(cfg.Rules)
	if err != nil {
		return err
	}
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
	return nil
}

func refreshSlots(cfg config.Config, ks keystore.KeyStore, slots *ssh.Slots, logger *log.Logger) error {
	if slots == nil {
		return nil
	}
	for _, target := range cfg.Targets {
		if target.SSH == nil {
			continue
		}
		pem, err := privatePEM(cfg, ks, target.SSH.KeyID)
		var signer gossh.Signer
		if err == nil {
			signer, err = gossh.ParsePrivateKey(pem)
			if err != nil {
				return err
			}
		} else if !errors.Is(err, keystore.ErrNotFound) {
			return err
		} else if logger != nil {
			logger.Printf("ssh key %s not loaded", target.SSH.KeyID)
		}
		slots.Put(ssh.Slot{
			Target: target.Name,
			KeyID:  target.SSH.KeyID,
			Signer: signer,
			Pinned: target.SSH.HostKey,
		})
	}
	return nil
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
