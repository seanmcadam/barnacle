// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"os"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

// ApplyFunc installs cfg on the running collectors and receivers.
// Restart lists changes that stay on disk until the process starts again.
type ApplyFunc func(context.Context, config.Config) (ApplyResult, error)

// ApplyResult is what a hot reload could not switch.
type ApplyResult struct {
	Restart []string
}

func (s *Server) config() config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

func (s *Server) updateConfig(fn func(*config.Config) error) error {
	_, err := s.commit(context.Background(), fn)
	return err
}

// SetApply installs the hot-reload hook. It is called once at startup,
// before requests are served.
func (s *Server) SetApply(fn ApplyFunc) {
	s.mu.Lock()
	s.apply = fn
	s.mu.Unlock()
}

func (s *Server) commit(ctx context.Context, fn func(*config.Config) error) (ApplyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return ApplyResult{}, errNoConfig
	}
	prev := cloneConfig(s.cfg)
	next := cloneConfig(s.cfg)
	if err := fn(&next); err != nil {
		return ApplyResult{}, err
	}
	if _, err := config.Marshal(next); err != nil {
		return ApplyResult{}, err
	}
	var note ApplyResult
	if s.apply != nil {
		var err error
		note, err = s.apply(ctx, next)
		if err != nil {
			return ApplyResult{}, err
		}
	}
	if err := config.SaveKeeping(s.path, next, s.clock.Now()); err != nil {
		if s.apply != nil {
			_, _ = s.apply(ctx, prev)
		}
		return ApplyResult{}, err
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return note, err
	}
	loaded, err := config.Unmarshal(data)
	if err != nil {
		return note, err
	}
	s.cfg = loaded
	if loc, locErr := timefmt.LoadZone(loaded.Timezone); locErr == nil {
		s.loc = loc
	}
	return note, nil
}

type errNoPath struct{}

func (errNoPath) Error() string { return "web: no config path" }

var errNoConfig = errNoPath{}

func cloneConfig(cfg config.Config) config.Config {
	cfg.Auth.Users = append([]config.User(nil), cfg.Auth.Users...)
	cfg.KeyStore.Keys = append([]config.KeyRef(nil), cfg.KeyStore.Keys...)
	cfg.Host.Disks = append([]string(nil), cfg.Host.Disks...)
	if cfg.Syslog.Enabled != nil {
		on := *cfg.Syslog.Enabled
		cfg.Syslog.Enabled = &on
	}
	if cfg.Traps.Enabled != nil {
		on := *cfg.Traps.Enabled
		cfg.Traps.Enabled = &on
	}
	cfg.Rules = append([]config.Rule(nil), cfg.Rules...)
	for i := range cfg.Rules {
		if cfg.Rules[i].Severity != nil {
			n := *cfg.Rules[i].Severity
			cfg.Rules[i].Severity = &n
		}
		if cfg.Rules[i].Facility != nil {
			n := *cfg.Rules[i].Facility
			cfg.Rules[i].Facility = &n
		}
	}
	cfg.Checks = append([]config.Check(nil), cfg.Checks...)
	for i := range cfg.Checks {
		cfg.Checks[i] = cloneCheck(cfg.Checks[i])
	}
	cfg.Targets = append([]config.Target(nil), cfg.Targets...)
	for i := range cfg.Targets {
		t := &cfg.Targets[i]
		t.UplinkMetrics = append([]string(nil), t.UplinkMetrics...)
		t.Latency = cloneThreshold(t.Latency)
		t.Loss = cloneThreshold(t.Loss)
		t.Unreachable = cloneThreshold(t.Unreachable)
		if t.SSH != nil {
			cp := *t.SSH
			if t.SSH.SMART != nil {
				sm := *t.SSH.SMART
				sm.Temperature = cloneThreshold(sm.Temperature)
				cp.SMART = &sm
			}
			t.SSH = &cp
		}
		if t.SNMP == nil {
			continue
		}
		snmp := *t.SNMP
		snmp.Interfaces = append([]config.Interface(nil), snmp.Interfaces...)
		for j := range snmp.Interfaces {
			snmp.Interfaces[j].Metrics = append([]string(nil), snmp.Interfaces[j].Metrics...)
			snmp.Interfaces[j].Bandwidth = cloneThreshold(snmp.Interfaces[j].Bandwidth)
			snmp.Interfaces[j].Errors = cloneThreshold(snmp.Interfaces[j].Errors)
		}
		t.SNMP = &snmp
	}
	return cfg
}

func cloneCheck(check config.Check) config.Check {
	check.Status = append([]int(nil), check.Status...)
	if check.Match != nil {
		match := *check.Match
		check.Match = &match
	}
	check.Slow = cloneThreshold(check.Slow)
	if check.CertDays != nil {
		days := *check.CertDays
		check.CertDays = &days
	}
	return check
}

func cloneThreshold(th *config.Threshold) *config.Threshold {
	if th == nil {
		return nil
	}
	cp := *th
	return &cp
}
