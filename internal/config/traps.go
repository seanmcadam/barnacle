// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

func (s *Syslog) prepare() {
	if s.Enabled == nil {
		s.Enabled = flag(true)
	}
	if s.UDP == "" {
		s.UDP = DefaultSyslogUDP
	}
	if s.TCP == "" {
		s.TCP = DefaultSyslogTCP
	}
}

func (s Syslog) validate() error {
	if err := validListen(s.UDP); err != nil {
		return fmt.Errorf("config: syslog.udp %s", s.UDP)
	}
	if err := validListen(s.TCP); err != nil {
		return fmt.Errorf("config: syslog.tcp %s", s.TCP)
	}
	return nil
}

func (t *Traps) prepare() {
	if t.Enabled == nil {
		t.Enabled = flag(false)
	}
	if t.Listen == "" {
		t.Listen = DefaultTrapListen
	}
}

func (t Traps) validate() error {
	if err := validListen(t.Listen); err != nil {
		return fmt.Errorf("config: traps.listen %s", t.Listen)
	}
	if t.On() && t.Community == "" && t.User == "" {
		return errors.New("config: traps require a community or SNMPv3 user")
	}
	if t.Community != "" {
		if err := validCommunity(t.Community); err != nil {
			return err
		}
	}
	if t.User == "" {
		if t.AuthProtocol != "" || t.AuthPass != "" || t.PrivProtocol != "" || t.PrivPass != "" || t.EngineID != "" {
			return errors.New("config: traps v3 fields require user")
		}
		return nil
	}
	if err := validToken("traps.user", t.User, 32); err != nil {
		return err
	}
	if err := validAuth(t.AuthProtocol, t.AuthPass); err != nil {
		return fmt.Errorf("config: traps %w", err)
	}
	if err := validPriv(t.PrivProtocol, t.PrivPass, t.AuthProtocol); err != nil {
		return fmt.Errorf("config: traps %w", err)
	}
	if t.EngineID != "" {
		if len(t.EngineID) > 64 {
			return fmt.Errorf("config: traps.engineId")
		}
		for _, r := range t.EngineID {
			if r < 0x21 || r > 0x7e {
				return fmt.Errorf("config: traps.engineId")
			}
		}
	}
	return nil
}

func (r Rule) validate() error {
	if err := validTargetName(r.Name); err != nil {
		return fmt.Errorf("config: rule %w", err)
	}
	if r.Host == "" && r.Severity == nil && r.Facility == nil && r.OID == "" && r.Message == "" {
		return fmt.Errorf("config: rule %s matches everything", r.Name)
	}
	if r.Host != "" {
		if err := validHost(r.Host); err != nil {
			return fmt.Errorf("config: rule %s host %q", r.Name, r.Host)
		}
	}
	if r.Severity != nil && (*r.Severity < 0 || *r.Severity > 7) {
		return fmt.Errorf("config: rule %s severity %d", r.Name, *r.Severity)
	}
	if r.Facility != nil && (*r.Facility < 0 || *r.Facility > 23) {
		return fmt.Errorf("config: rule %s facility %d", r.Name, *r.Facility)
	}
	if err := validRuleOID(r.OID); err != nil {
		return fmt.Errorf("config: rule %s %w", r.Name, err)
	}
	if r.Message != "" {
		if len(r.Message) > 256 {
			return fmt.Errorf("config: rule %s message", r.Name)
		}
		if _, err := regexp.Compile(r.Message); err != nil {
			return fmt.Errorf("config: rule %s message", r.Name)
		}
	}
	return nil
}

func validRuleOID(oid string) error {
	if oid == "" {
		return nil
	}
	oid = strings.TrimPrefix(oid, ".")
	if oid == "" || len(oid) > 128 {
		return errors.New("oid")
	}
	for _, part := range strings.Split(oid, ".") {
		if part == "" {
			return errors.New("oid")
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return errors.New("oid")
			}
		}
	}
	return nil
}
