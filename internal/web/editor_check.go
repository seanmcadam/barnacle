// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

func applyCheck(cfg *config.Config, v url.Values) error {
	name := strings.TrimSpace(v.Get("name"))
	orig := strings.TrimSpace(v.Get("orig_name"))
	if orig == "" {
		orig = name
	}
	check := config.Check{Name: name}
	if prev, ok := findCheck(cfg, orig); ok {
		check = prev
		check.Name = name
	}
	kind := strings.TrimSpace(v.Get("kind"))
	if _, exists := findCheck(cfg, orig); exists && formHas(v, "kind") && kind != check.Kind {
		// Drop fields that belong only to the previous kind. A DNS check
		// cannot keep a URL, and an HTTP check cannot keep a query.
		clearCheckKind(&check, check.Kind)
	}
	if err := patchCheck(&check, v); err != nil {
		return err
	}
	if orig != "" && orig != name {
		if _, taken := findCheck(cfg, name); taken {
			return fmt.Errorf("a target named %q already exists", name)
		}
		if err := renameCheck(cfg, orig, check); err != nil {
			return err
		}
		return prepareConfig(cfg)
	}
	cfg.SetCheck(check)
	return prepareConfig(cfg)
}

func renameCheck(cfg *config.Config, orig string, check config.Check) error {
	for i := range cfg.Targets {
		for j := range cfg.Targets[i].Checks {
			if cfg.Targets[i].Checks[j].Name != orig {
				continue
			}
			cfg.Targets[i].Checks[j] = check
			return nil
		}
	}
	return fmt.Errorf("no check named %q", orig)
}

func findCheck(cfg *config.Config, name string) (config.Check, bool) {
	for _, target := range cfg.Targets {
		for _, check := range target.Checks {
			if check.Name == name {
				return check, true
			}
		}
	}
	return config.Check{}, false
}

// patchCheck writes the fields that this submission includes.
// A missing key keeps the value already on check, so an edit does not
// zero timeout, down/up, certDays, redirects, or any other input the
// form did not send. A present key is applied, and an empty text field
// clears that text. Blank numbers and blank optional pairs are left as
// they are, because an empty timeout or cert pair is not a stored value.
func patchCheck(check *config.Check, v url.Values) error {
	if formHas(v, "kind") {
		check.Kind = strings.TrimSpace(v.Get("kind"))
	}
	if formHas(v, "display") {
		check.Display = strings.TrimSpace(v.Get("display"))
	}
	if formHas(v, "liveness") {
		check.Liveness = flagOn(v.Get("liveness"))
	}
	if formHas(v, "server") {
		check.Server = strings.TrimSpace(v.Get("server"))
	}
	if formHas(v, "query") {
		check.Query = strings.TrimSpace(v.Get("query"))
	}
	if formHas(v, "type") {
		check.Type = strings.TrimSpace(v.Get("type"))
	}
	if formHas(v, "expected") {
		check.Expected = strings.TrimSpace(v.Get("expected"))
	}
	if formHas(v, "url") {
		check.URL = strings.TrimSpace(v.Get("url"))
	}
	if formHas(v, "method") {
		check.Method = strings.TrimSpace(v.Get("method"))
	}
	if formHas(v, "follow") {
		check.FollowRedirects = flagOn(v.Get("follow"))
	}
	if formHas(v, "skipVerify") {
		check.SkipVerify = flagOn(v.Get("skipVerify"))
	}
	if formHas(v, "downAfter") {
		down, err := optInt(v.Get("downAfter"))
		if err != nil {
			return err
		}
		if down > 0 {
			check.DownAfter = down
		}
	}
	if formHas(v, "upAfter") {
		up, err := optInt(v.Get("upAfter"))
		if err != nil {
			return err
		}
		if up > 0 {
			check.UpAfter = up
		}
	}
	if formHas(v, "timeout") {
		if timeout := strings.TrimSpace(v.Get("timeout")); timeout != "" {
			check.Timeout = timeout
		}
	}
	if formHas(v, "status") {
		if raw := strings.TrimSpace(v.Get("status")); raw != "" {
			var codes []int
			for _, part := range strings.Split(raw, ",") {
				n, err := parseFormInt("status", strings.TrimSpace(part))
				if err != nil {
					return err
				}
				codes = append(codes, n)
			}
			check.Status = codes
		}
	}
	if formHas(v, "matchKind") {
		if kind := strings.TrimSpace(v.Get("matchKind")); kind != "" {
			check.Match = &config.Match{Kind: kind, Expr: v.Get("matchExpr")}
		}
	}
	if formHas(v, "slowWarn") || formHas(v, "slowCritical") {
		slow, err := pair(v, "slow")
		if err != nil {
			return err
		}
		if slow != nil {
			check.Slow = slow
		}
	}
	if formHas(v, "certWarn") || formHas(v, "certCritical") {
		warn, crit, ok, err := certPair(v)
		if err != nil {
			return err
		}
		if ok {
			check.CertDays = &config.CertDays{Warn: warn, Critical: crit}
		}
	}
	return nil
}

func clearCheckKind(check *config.Check, kind string) {
	switch kind {
	case config.KindHTTP:
		check.URL = ""
		check.Method = ""
		check.Status = nil
		check.FollowRedirects = false
		check.Match = nil
		check.SkipVerify = false
		check.Slow = nil
		check.CertDays = nil
	case config.KindDNS:
		check.Server = ""
		check.Query = ""
		check.Type = ""
		check.Expected = ""
	}
}

func deleteCheck(cfg *config.Config, name string) error {
	name = strings.TrimSpace(name)
	var owner *config.Target
	for i := range cfg.Targets {
		for _, item := range cfg.Targets[i].Checks {
			if item.Name == name {
				copied := cfg.Targets[i]
				owner = &copied
			}
		}
	}
	if owner == nil {
		return fmt.Errorf("no check named %q", name)
	}
	idle := !owner.Pinged() && owner.SNMP == nil && owner.SSH == nil && len(owner.Checks) == 1
	if idle {
		if err := guardTargetRemoval(*cfg, *owner); err != nil {
			return err
		}
	}
	cfg.RemoveCheck(name)
	return prepareConfig(cfg)
}
