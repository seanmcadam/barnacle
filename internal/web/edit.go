// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"os"

	"github.com/seanmcadam/barnacle/internal/config"
)

func (s *Server) config() config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

func (s *Server) updateConfig(fn func(*config.Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return errNoConfig
	}
	next := cloneConfig(s.cfg)
	if err := fn(&next); err != nil {
		return err
	}
	if err := config.Save(s.path, next); err != nil {
		return err
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	loaded, err := config.Unmarshal(data)
	if err != nil {
		return err
	}
	s.cfg = loaded
	return nil
}

type errNoPath struct{}

func (errNoPath) Error() string { return "web: no config path" }

var errNoConfig = errNoPath{}

func cloneConfig(cfg config.Config) config.Config {
	cfg.Auth.Users = append([]config.User(nil), cfg.Auth.Users...)
	cfg.KeyStore.Keys = append([]config.KeyRef(nil), cfg.KeyStore.Keys...)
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

func cloneThreshold(th *config.Threshold) *config.Threshold {
	if th == nil {
		return nil
	}
	cp := *th
	return &cp
}
