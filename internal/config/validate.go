// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func (c Config) validate() error {
	if err := validStoragePath(c.StoragePath); err != nil {
		return err
	}
	if err := c.Probe.validate(); err != nil {
		return err
	}
	switch c.Clock {
	case timefmt.Hour24, timefmt.Hour12:
	default:
		return fmt.Errorf("config: clock %q must be %s or %s", c.Clock, timefmt.Hour24, timefmt.Hour12)
	}
	if c.Timezone != "" {
		if len(c.Timezone) > 128 || strings.ContainsRune(c.Timezone, 0) {
			return fmt.Errorf("config: timezone %q", c.Timezone)
		}
		if _, err := timefmt.LoadZone(c.Timezone); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	switch c.KeyStore.Mode {
	case ModeKeystore, ModeInline:
	default:
		return fmt.Errorf("config: keyStore.mode %q", c.KeyStore.Mode)
	}
	if c.KeyStore.Mode == ModeInline && !c.KeyStore.InlineAck {
		return errors.New("config: inline key store requires inlineAck")
	}
	seen := make(map[string]struct{}, len(c.KeyStore.Keys))
	for _, key := range c.KeyStore.Keys {
		if err := ValidKeyID(key.ID); err != nil {
			return err
		}
		if _, ok := seen[key.ID]; ok {
			return fmt.Errorf("config: duplicate key id %q", key.ID)
		}
		seen[key.ID] = struct{}{}
		if key.PrivateKey != "" && c.KeyStore.Mode != ModeInline {
			return fmt.Errorf("config: private key %q is not stored in the config in keystore mode", key.ID)
		}
		if key.PrivateKey != "" {
			if err := validInlinePrivateKey(key.ID, key.PrivateKey); err != nil {
				return err
			}
		}
		if err := key.validate(); err != nil {
			return err
		}
	}
	if c.Notifier != NotifierNull {
		return fmt.Errorf("config: notifier %q", c.Notifier)
	}
	switch c.Auth.Mode {
	case AuthNone, AuthLocal:
	default:
		return fmt.Errorf("config: auth.mode %q", c.Auth.Mode)
	}
	if err := validListen(c.Listen); err != nil {
		return err
	}
	seenUser := make(map[string]struct{}, len(c.Auth.Users))
	for _, user := range c.Auth.Users {
		if err := validUserName(user.Name); err != nil {
			return err
		}
		if _, ok := seenUser[user.Name]; ok {
			return fmt.Errorf("config: duplicate user %q", user.Name)
		}
		seenUser[user.Name] = struct{}{}
		if err := validPasswordHash(user.Name, user.PasswordHash); err != nil {
			return err
		}
	}
	if c.Auth.Mode == AuthLocal && len(c.Auth.Users) == 0 {
		return errors.New("config: auth local requires a user")
	}
	if err := positiveDuration("interval", c.Interval, MinInterval, 24*time.Hour); err != nil {
		return err
	}
	if err := validRetention("retention.metrics", c.Retention.Metrics); err != nil {
		return err
	}
	if err := validRetention("retention.events", c.Retention.Events); err != nil {
		return err
	}
	if c.Ping.Count < 1 || c.Ping.Count > 100 {
		return fmt.Errorf("config: ping count %d", c.Ping.Count)
	}
	if err := positiveDuration("ping.period", c.Ping.Period, time.Millisecond, time.Minute); err != nil {
		return err
	}
	if err := positiveDuration("ping.timeout", c.Ping.Timeout, time.Millisecond, time.Minute); err != nil {
		return err
	}
	seenTarget := make(map[string]struct{}, len(c.Targets))
	seenIP := make(map[string]string, len(c.Targets))
	for _, target := range c.Targets {
		label := target.ScheduleName()
		if target.Name != "" {
			if err := validTargetName(target.Name); err != nil {
				return err
			}
		}
		if label == "" {
			return errors.New("config: target has no name or address")
		}
		// A unit that is not pinged is not a monitor. Its schedule name is
		// the address, and a check on that unit may use the same text.
		// The check name is what /device, the scheduler, and logs use.
		if target.Pinged() {
			if _, ok := seenTarget[label]; ok {
				return fmt.Errorf("config: duplicate target %q", label)
			}
			seenTarget[label] = struct{}{}
		}
		if err := validAddress(target.Address); err != nil {
			return err
		}
		if ip, err := model.CanonicalIP(strings.TrimSpace(target.Address)); err == nil {
			if prev, ok := seenIP[ip]; ok {
				return fmt.Errorf("config: duplicate address %s on %q and %q", ip, prev, label)
			}
			seenIP[ip] = label
		}
		if !target.Pinged() && target.SNMP == nil && target.SSH == nil && len(target.Checks) == 0 {
			return fmt.Errorf("config: target %s has nothing to collect", label)
		}
		if err := validAfter("target", label, target.DownAfter, target.UpAfter); err != nil {
			return err
		}
		if err := validBoundedThreshold("latency", target.Latency, maxLatencyMS); err != nil {
			return err
		}
		if err := validBoundedThreshold("loss", target.Loss, maxLossPercent); err != nil {
			return err
		}
		if err := validBoundedThreshold("unreachable", target.Unreachable, maxUnreachable); err != nil {
			return err
		}
		if err := validDisplay(target.Display); err != nil {
			return err
		}
		if err := validUplinkMetrics(target.UplinkMetrics); err != nil {
			return err
		}
		if target.SNMP != nil {
			if err := target.SNMP.validate(label); err != nil {
				return err
			}
		}
		if target.SSH != nil {
			if err := target.SSH.validate(label, seen); err != nil {
				return err
			}
		}
		for _, check := range target.Checks {
			if err := validTargetName(check.Name); err != nil {
				return err
			}
			if _, ok := seenTarget[check.Name]; ok {
				return fmt.Errorf("config: duplicate target %q", check.Name)
			}
			seenTarget[check.Name] = struct{}{}
			if err := check.validate(); err != nil {
				return err
			}
		}
	}
	if err := c.validateDependsOn(); err != nil {
		return err
	}
	if err := c.Host.validate(); err != nil {
		return err
	}
	for _, dish := range c.Starlink {
		if err := validTargetName(dish.Name); err != nil {
			return err
		}
		if _, ok := seenTarget[dish.Name]; ok {
			return fmt.Errorf("config: duplicate target %q", dish.Name)
		}
		seenTarget[dish.Name] = struct{}{}
		if err := dish.validate(); err != nil {
			return err
		}
	}
	if c.Host.Enabled {
		if _, ok := seenTarget[HostName]; ok {
			return fmt.Errorf("config: duplicate target %q", HostName)
		}
	}
	if err := validRenderer(c.GraphRenderer); err != nil {
		return err
	}
	if err := validGrafana(c.Grafana); err != nil {
		return err
	}
	if err := c.Syslog.validate(); err != nil {
		return err
	}
	if err := c.Traps.validate(); err != nil {
		return err
	}
	seenRule := make(map[string]struct{}, len(c.Rules))
	for _, rule := range c.Rules {
		if err := rule.validate(); err != nil {
			return err
		}
		if _, ok := seenRule[rule.Name]; ok {
			return fmt.Errorf("config: duplicate rule %q", rule.Name)
		}
		seenRule[rule.Name] = struct{}{}
	}
	if err := c.HomeGraphs.validate(c.Targets, true); err != nil {
		return err
	}
	if err := validHomeGraphOrder(c.HomeGraphOrder); err != nil {
		return err
	}
	return nil
}

// validateLoad is validate, except a homeGraphs DNS or HTTP series that
// omits check, or names no matching check, is left for the homepage.
// A file main accepted must still boot. Save and barnacle check stay strict.
func (c Config) validateLoad() error {
	if err := c.validate(); err != nil {
		var amb *HomeGraphAmbiguousError
		var missing *HomeGraphCheckError
		if errors.As(err, &amb) || errors.As(err, &missing) {
			if err := c.HomeGraphs.validate(c.Targets, false); err != nil {
				return err
			}
			return validHomeGraphOrder(c.HomeGraphOrder)
		}
		return err
	}
	return nil
}

func positiveDuration(name, value string, min, max time.Duration) error {
	d, err := time.ParseDuration(value)
	if err != nil {
		return fmt.Errorf("config: %s %q", name, value)
	}
	if d < min || d > max {
		return fmt.Errorf("config: %s %s", name, value)
	}
	return nil
}

const (
	minRetention = time.Hour
	maxRetention = 3650 * 24 * time.Hour
)

func parseRetention(name, value string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(value, "d"); ok && days != "" && !strings.ContainsAny(days, "hmsuµn") {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("config: %s %q", name, value)
		}
		if n > int(maxRetention/(24*time.Hour)) {
			return 0, fmt.Errorf("config: %s %s", name, value)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("config: %s %q", name, value)
	}
	return d, nil
}

func validRetention(name, value string) error {
	d, err := parseRetention(name, value)
	if err != nil {
		return err
	}
	if d < minRetention || d > maxRetention {
		return fmt.Errorf("config: %s %s", name, value)
	}
	return nil
}

func validStoragePath(path string) error {
	if path == "" {
		return nil
	}
	if err := validAbsPath("storagePath", path); err != nil {
		return err
	}
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if part == ".." {
			return fmt.Errorf("config: storagePath %q", path)
		}
	}
	return validStoragePrefix(path)
}

func (p Probe) validate() error {
	for _, raw := range p.AllowCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return fmt.Errorf("config: probe.allowCidrs")
		}
		if _, _, err := net.ParseCIDR(raw); err != nil {
			if ip := net.ParseIP(raw); ip == nil {
				return fmt.Errorf("config: probe.allowCidrs %q", raw)
			}
		}
	}
	return nil
}

// WeakSNMPAuth reports whether cfg uses deprecated SNMPv3 MD5 or DES.
func (c Config) WeakSNMPAuth() bool {
	if weakSNMP(c.Traps.AuthProtocol, c.Traps.PrivProtocol) {
		return true
	}
	for _, target := range c.Targets {
		if target.SNMP != nil && weakSNMP(target.SNMP.AuthProtocol, target.SNMP.PrivProtocol) {
			return true
		}
	}
	return false
}

func weakSNMP(auth, priv string) bool {
	return auth == "MD5" || priv == "DES"
}

func validInlinePrivateKey(id, privateKey string) error {
	block, _ := pem.Decode([]byte(privateKey))
	if block == nil {
		return fmt.Errorf("config: key %s privateKey is not PEM", id)
	}
	raw, err := ssh.ParseRawPrivateKey([]byte(privateKey))
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil
		}
		return fmt.Errorf("config: key %s privateKey: %w", id, err)
	}
	switch key := raw.(type) {
	case ed25519.PrivateKey:
		return nil
	case *ed25519.PrivateKey:
		if key == nil {
			return fmt.Errorf("config: key %s privateKey is not ed25519", id)
		}
		return nil
	default:
		return fmt.Errorf("config: key %s privateKey is not ed25519", id)
	}
}

const (
	maxDownUpAfter   = 100
	maxLatencyMS     = 60000
	maxLossPercent   = 100
	maxUnreachable   = 1
	maxBandwidthRate = 1.25e10
	maxErrorRate     = 1e6
	maxTemperatureC  = 150
	maxSlowMS        = 60000
	maxCertDaysValue = 3650
	minHomeOrder     = -1000
	maxHomeOrder     = 1000
	maxHomeTitle     = 128
)

func validAfter(kind, label string, down, up int) error {
	if down < 1 || down > maxDownUpAfter || up < 1 || up > maxDownUpAfter {
		return fmt.Errorf("config: %s %s downAfter %d upAfter %d", kind, label, down, up)
	}
	return nil
}

func validHomeTitle(what, title string) error {
	if title == "" || len(title) > maxHomeTitle || strings.ContainsAny(title, "\r\n\x00") {
		return fmt.Errorf("config: %s %q", what, title)
	}
	return nil
}

func validBoundedThreshold(name string, th *Threshold, max float64) error {
	if err := validThreshold(name, th); err != nil {
		return err
	}
	if th != nil && (th.Warn > max || th.Critical > max) {
		return fmt.Errorf("config: %s warn %v critical %v", name, th.Warn, th.Critical)
	}
	return nil
}

func validUserName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("config: user %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: user %q", name)
		}
	}
	return nil
}

func validPasswordHash(name, hash string) error {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost < bcrypt.MinCost || cost > 14 {
		return fmt.Errorf("config: user %s passwordHash", name)
	}
	return nil
}

func validTargetName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("config: target name %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: target name %q", name)
		}
	}
	return nil
}

func validAddress(address string) error {
	if err := validHost(address); err != nil {
		return fmt.Errorf("config: address %q", address)
	}
	return nil
}

func validRenderer(name string) error {
	switch name {
	case RendererNative, RendererGrafana:
		return nil
	default:
		return fmt.Errorf("config: graphRenderer %q", name)
	}
}

func validDisplay(name string) error {
	switch name {
	case DisplayStatus, DisplayGraph:
		return nil
	default:
		return fmt.Errorf("config: display %q", name)
	}
}

func validUplinkMetrics(metrics []string) error {
	seen := make(map[string]struct{}, len(metrics))
	for _, metric := range metrics {
		switch metric {
		case UplinkMin, UplinkAvg, UplinkMax, UplinkLoss:
		default:
			return fmt.Errorf("config: uplink metric %q", metric)
		}
		if _, ok := seen[metric]; ok {
			return fmt.Errorf("config: duplicate uplink metric %q", metric)
		}
		seen[metric] = struct{}{}
	}
	return nil
}

func validGrafana(g Grafana) error {
	if g.URL != "" {
		u, err := url.Parse(g.URL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("config: grafana.url %q", g.URL)
		}
		if len(g.URL) > 256 {
			return fmt.Errorf("config: grafana.url %q", g.URL)
		}
		if err := validURLHost(u); err != nil {
			return fmt.Errorf("config: grafana.url %q", g.URL)
		}
	}
	if g.OrgID < 1 || g.OrgID > 10000 {
		return fmt.Errorf("config: grafana.orgId %d", g.OrgID)
	}
	if err := validToken("grafana.dashboardUid", g.DashboardUID, 64); err != nil {
		return err
	}
	return nil
}

func validToken(what, name string, max int) error {
	if name == "" || len(name) > max {
		return fmt.Errorf("config: %s %q", what, name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: %s %q", what, name)
		}
	}
	return nil
}

func validThreshold(name string, th *Threshold) error {
	if th == nil {
		return nil
	}
	if math.IsNaN(th.Warn) || math.IsNaN(th.Critical) || math.IsInf(th.Warn, 0) || math.IsInf(th.Critical, 0) {
		return fmt.Errorf("config: %s threshold is not finite", name)
	}
	if th.Warn < 0 || th.Critical < 0 || th.Warn > th.Critical {
		return fmt.Errorf("config: %s warn %v critical %v", name, th.Warn, th.Critical)
	}
	return nil
}
