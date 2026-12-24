// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"net/url"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

func applyRule(cfg *config.Config, v url.Values) error {
	rule := config.Rule{
		Name:    strings.TrimSpace(v.Get("name")),
		Host:    strings.TrimSpace(v.Get("host")),
		OID:     strings.TrimSpace(v.Get("oid")),
		Message: strings.TrimSpace(v.Get("message")),
	}
	if raw := strings.TrimSpace(v.Get("severity")); raw != "" {
		n, err := parseFormInt("rule severity", raw)
		if err != nil {
			return err
		}
		rule.Severity = &n
	}
	if raw := strings.TrimSpace(v.Get("facility")); raw != "" {
		n, err := parseFormInt("rule facility", raw)
		if err != nil {
			return err
		}
		rule.Facility = &n
	}
	replaced := false
	for i := range cfg.Rules {
		if cfg.Rules[i].Name == rule.Name {
			cfg.Rules[i] = rule
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Rules = append(cfg.Rules, rule)
	}
	return prepareConfig(cfg)
}

func deleteRule(cfg *config.Config, name string) error {
	next := cfg.Rules[:0]
	for _, rule := range cfg.Rules {
		if rule.Name != name {
			next = append(next, rule)
		}
	}
	cfg.Rules = next
	return prepareConfig(cfg)
}
