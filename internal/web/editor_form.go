// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"golang.org/x/crypto/bcrypt"
)

func applyGeneral(cfg *config.Config, v url.Values) error {
	cfg.Timezone = strings.TrimSpace(v.Get("timezone"))
	if clock := strings.TrimSpace(v.Get("clock")); clock != "" {
		cfg.Clock = clock
	}
	if listen := strings.TrimSpace(v.Get("listen")); listen != "" {
		cfg.Listen = listen
	}
	cfg.StoragePath = strings.TrimSpace(v.Get("storagePath"))
	if interval := strings.TrimSpace(v.Get("interval")); interval != "" {
		cfg.Interval = interval
	}
	if metrics := strings.TrimSpace(v.Get("retentionMetrics")); metrics != "" {
		cfg.Retention.Metrics = metrics
	}
	if events := strings.TrimSpace(v.Get("retentionEvents")); events != "" {
		cfg.Retention.Events = events
	}
	if notifier := strings.TrimSpace(v.Get("notifier")); notifier != "" {
		cfg.Notifier = notifier
	}
	if renderer := strings.TrimSpace(v.Get("graphRenderer")); renderer != "" {
		cfg.GraphRenderer = renderer
	}
	cfg.Grafana.URL = strings.TrimSpace(v.Get("grafanaUrl"))
	if org := strings.TrimSpace(v.Get("grafanaOrg")); org != "" {
		n, err := parseFormInt("grafana.orgId", org)
		if err != nil {
			return err
		}
		cfg.Grafana.OrgID = n
	}
	if uid := strings.TrimSpace(v.Get("grafanaDashboard")); uid != "" {
		cfg.Grafana.DashboardUID = uid
	}
	cfg.Grafana.AllowEmbedding = flagOn(v.Get("grafanaEmbed"))
	if raw := strings.TrimSpace(v.Get("pingCount")); raw != "" {
		n, err := parseFormInt("ping count", raw)
		if err != nil {
			return err
		}
		cfg.Ping.Count = n
	}
	if period := strings.TrimSpace(v.Get("pingPeriod")); period != "" {
		cfg.Ping.Period = period
	}
	if timeout := strings.TrimSpace(v.Get("pingTimeout")); timeout != "" {
		cfg.Ping.Timeout = timeout
	}
	cfg.SecureCookies = flagOn(v.Get("secureCookies"))
	cfg.Probe.AllowCIDRs = splitList(v.Get("probeAllowCidrs"))
	return prepareConfig(cfg)
}

func applyAuth(cfg *config.Config, v url.Values) error {
	mode := strings.TrimSpace(v.Get("mode"))
	if mode == "" {
		mode = config.AuthNone
	}
	names := v["user"]
	passwords := v["password"]
	hashes := v["hash"]
	drop := map[string]bool{}
	for _, name := range v["delete"] {
		drop[name] = true
	}
	users := make([]config.User, 0, len(names))
	for i, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || drop[name] {
			continue
		}
		hash := ""
		if i < len(hashes) {
			hash = hashes[i]
		}
		pass := ""
		if i < len(passwords) {
			pass = passwords[i]
		}
		if pass != "" {
			if err := validUIPassword(pass); err != nil {
				return err
			}
			sum, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
			if err != nil {
				return err
			}
			hash = string(sum)
		}
		users = append(users, config.User{Name: name, PasswordHash: hash})
	}
	cfg.Auth.Mode = mode
	cfg.Auth.Users = users
	return prepareConfig(cfg)
}

func applyHost(cfg *config.Config, v url.Values) error {
	cfg.Host.Enabled = flagOn(v.Get("enabled"))
	if proc := strings.TrimSpace(v.Get("proc")); proc != "" {
		cfg.Host.Proc = proc
	}
	if sys := strings.TrimSpace(v.Get("sys")); sys != "" {
		cfg.Host.Sys = sys
	}
	// An omitted disks field leaves the stored list. A present field replaces
	// it, including an empty field, which clears the list. Nil would be
	// filled back to "/" when the config is prepared.
	if formHas(v, "disks") {
		cfg.Host.Disks = splitList(v.Get("disks"))
	}
	cfg.Host.SkipNet = flagOn(v.Get("skipNet"))
	return prepareConfig(cfg)
}

func splitList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func applySyslog(cfg *config.Config, v url.Values) error {
	cfg.Syslog.Enabled = boolPtr(flagOn(v.Get("enabled")))
	if udp := strings.TrimSpace(v.Get("udp")); udp != "" {
		cfg.Syslog.UDP = udp
	}
	if tcp := strings.TrimSpace(v.Get("tcp")); tcp != "" {
		cfg.Syslog.TCP = tcp
	}
	return prepareConfig(cfg)
}

func applyTraps(cfg *config.Config, v url.Values) error {
	prev := cfg.Traps
	cfg.Traps.Enabled = boolPtr(flagOn(v.Get("enabled")))
	if listen := strings.TrimSpace(v.Get("listen")); listen != "" {
		cfg.Traps.Listen = listen
	}
	cfg.Traps.Community = v.Get("community")
	cfg.Traps.User = strings.TrimSpace(v.Get("user"))
	cfg.Traps.AuthProtocol = strings.TrimSpace(v.Get("authProtocol"))
	cfg.Traps.AuthPass = v.Get("authPass")
	cfg.Traps.PrivProtocol = strings.TrimSpace(v.Get("privProtocol"))
	cfg.Traps.PrivPass = v.Get("privPass")
	cfg.Traps.EngineID = strings.TrimSpace(v.Get("engineId"))
	if cfg.Traps.Community == "" {
		cfg.Traps.Community = prev.Community
	}
	if cfg.Traps.AuthPass == "" {
		cfg.Traps.AuthPass = prev.AuthPass
	}
	if cfg.Traps.PrivPass == "" {
		cfg.Traps.PrivPass = prev.PrivPass
	}
	return prepareConfig(cfg)
}

func formHas(v url.Values, key string) bool {
	_, ok := v[key]
	return ok
}

func containsName(values []string, name string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == name {
			return true
		}
	}
	return false
}

func applyHomeGraphs(cfg *config.Config, v url.Values) error {
	raw := strings.TrimSpace(v.Get("homeGraphs"))
	if raw == "" {
		cfg.HomeGraphs = nil
		return prepareConfig(cfg)
	}
	var graphs config.HomeGraphs
	if err := json.Unmarshal([]byte(raw), &graphs); err != nil {
		return fmt.Errorf("config: homeGraphs: %w", err)
	}
	cfg.HomeGraphs = &graphs
	return prepareConfig(cfg)
}

// prepareConfig validates cfg and stores the prepared copy.
// Validate and Marshal do not modify the value they are given. The form
// is the document about to be saved, so its defaults are written back.
func prepareConfig(cfg *config.Config) error {
	data, err := config.Marshal(*cfg)
	if err != nil {
		return err
	}
	next, err := config.Unmarshal(data)
	if err != nil {
		return err
	}
	*cfg = next
	return nil
}

func boolPtr(v bool) *bool { return &v }

func optInt(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	return parseFormInt("integer", raw)
}

func parseFormInt(what, raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s %q", what, raw)
	}
	if n < 0 {
		return 0, fmt.Errorf("config: %s %d is negative", what, n)
	}
	return n, nil
}

func pair(v url.Values, prefix string) (*config.Threshold, error) {
	warn := strings.TrimSpace(v.Get(prefix + "Warn"))
	crit := strings.TrimSpace(v.Get(prefix + "Critical"))
	if warn == "" && crit == "" {
		return nil, nil
	}
	w, err := strconv.ParseFloat(warn, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s warn", prefix)
	}
	c, err := strconv.ParseFloat(crit, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s critical", prefix)
	}
	return &config.Threshold{Warn: w, Critical: c}, nil
}

func pairIndexed(v url.Values, prefix string, index int) (*config.Threshold, error) {
	warns := v[prefix+"Warn"]
	crits := v[prefix+"Critical"]
	if index >= len(warns) && index >= len(crits) {
		return nil, nil
	}
	warn, crit := "", ""
	if index < len(warns) {
		warn = strings.TrimSpace(warns[index])
	}
	if index < len(crits) {
		crit = strings.TrimSpace(crits[index])
	}
	if warn == "" && crit == "" {
		return nil, nil
	}
	w, err := strconv.ParseFloat(warn, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s warn", prefix)
	}
	c, err := strconv.ParseFloat(crit, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s critical", prefix)
	}
	return &config.Threshold{Warn: w, Critical: c}, nil
}

func certPair(v url.Values) (float64, float64, bool, error) {
	warn := strings.TrimSpace(v.Get("certWarn"))
	crit := strings.TrimSpace(v.Get("certCritical"))
	if warn == "" && crit == "" {
		return 0, 0, false, nil
	}
	w, err := strconv.ParseFloat(warn, 64)
	if err != nil {
		return 0, 0, false, fmt.Errorf("config: certDays warn")
	}
	c, err := strconv.ParseFloat(crit, 64)
	if err != nil {
		return 0, 0, false, fmt.Errorf("config: certDays critical")
	}
	return w, c, true, nil
}
