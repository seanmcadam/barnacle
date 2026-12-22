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
	"math"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (h *Host) prepare() {
	if h.Proc == "" {
		h.Proc = DefaultProcPath
	}
	if h.Sys == "" {
		h.Sys = DefaultSysPath
	}
	if h.Disks == nil {
		h.Disks = []string{"/"}
	}
}

func (h Host) validate() error {
	if err := validAbsPath("host.proc", h.Proc); err != nil {
		return err
	}
	if err := validAbsPath("host.sys", h.Sys); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(h.Disks))
	for _, disk := range h.Disks {
		if err := validAbsPath("host.disks", disk); err != nil {
			return err
		}
		if _, ok := seen[disk]; ok {
			return fmt.Errorf("config: duplicate disk %q", disk)
		}
		seen[disk] = struct{}{}
	}
	return nil
}

func (c *Check) prepare() {
	if c.Display == "" {
		c.Display = DisplayStatus
	}
	if c.DownAfter == 0 {
		c.DownAfter = DefaultDownAfter
	}
	if c.UpAfter == 0 {
		c.UpAfter = DefaultUpAfter
	}
	if c.Timeout == "" {
		c.Timeout = DefaultCheckTimeout
	}
	switch c.Kind {
	case KindDNS:
		if c.Type == "" {
			c.Type = DefaultDNSType
		}
	case KindHTTP:
		if c.Method == "" {
			c.Method = DefaultHTTPMethod
		}
		if c.Status == nil {
			c.Status = []int{200}
		}
	}
}

func (c Check) validate() error {
	if c.DownAfter < 1 || c.UpAfter < 1 {
		return fmt.Errorf("config: check %s downAfter %d upAfter %d", c.Name, c.DownAfter, c.UpAfter)
	}
	if c.Display != DisplayStatus {
		return fmt.Errorf("config: check %s display %q", c.Name, c.Display)
	}
	if err := positiveDuration(c.Name+" timeout", c.Timeout, 100*time.Millisecond, time.Minute); err != nil {
		return err
	}
	switch c.Kind {
	case KindDNS:
		if c.httpConfigured() {
			return fmt.Errorf("config: %s dns check has http fields", c.Name)
		}
		return c.validateDNS()
	case KindHTTP:
		if c.dnsConfigured() {
			return fmt.Errorf("config: %s http check has dns fields", c.Name)
		}
		return c.validateHTTP()
	default:
		return fmt.Errorf("config: check %s kind %q", c.Name, c.Kind)
	}
}

func (c Check) validateDNS() error {
	if err := validDNSServer(c.Server); err != nil {
		return fmt.Errorf("config: %s %w", c.Name, err)
	}
	switch c.Type {
	case "A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR":
	default:
		return fmt.Errorf("config: %s dns type %q", c.Name, c.Type)
	}
	if c.Type == "PTR" {
		if net.ParseIP(c.Query) == nil {
			return fmt.Errorf("config: %s ptr query %q", c.Name, c.Query)
		}
	} else if err := validDNSName(c.Query); err != nil {
		return fmt.Errorf("config: %s %w", c.Name, err)
	}
	if c.Expected != "" && (len(c.Expected) > 1024 || strings.ContainsAny(c.Expected, "\r\n\x00")) {
		return fmt.Errorf("config: %s dns expected", c.Name)
	}
	return nil
}

func (c Check) validateHTTP() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || len(c.URL) > 2048 {
		return fmt.Errorf("config: %s url %q", c.Name, c.URL)
	}
	switch c.Method {
	case "GET", "HEAD", "POST":
	default:
		return fmt.Errorf("config: %s method %q", c.Name, c.Method)
	}
	if len(c.Status) == 0 || len(c.Status) > 8 {
		return fmt.Errorf("config: %s status", c.Name)
	}
	seen := make(map[int]struct{}, len(c.Status))
	for _, code := range c.Status {
		if code < 100 || code > 599 {
			return fmt.Errorf("config: %s status %d", c.Name, code)
		}
		if _, ok := seen[code]; ok {
			return fmt.Errorf("config: %s duplicate status %d", c.Name, code)
		}
		seen[code] = struct{}{}
	}
	if c.Method == "HEAD" && c.Match != nil {
		return fmt.Errorf("config: %s HEAD has no body to match", c.Name)
	}
	if err := c.Match.validate(); err != nil {
		return fmt.Errorf("config: %s %w", c.Name, err)
	}
	if err := validThreshold(c.Name+" slow", c.Slow); err != nil {
		return err
	}
	if c.CertDays != nil {
		if u.Scheme != "https" {
			return fmt.Errorf("config: %s certDays requires https", c.Name)
		}
		if err := validCertDays(*c.CertDays); err != nil {
			return fmt.Errorf("config: %s %w", c.Name, err)
		}
	}
	if c.SkipVerify && u.Scheme != "https" {
		return fmt.Errorf("config: %s skipVerify requires https", c.Name)
	}
	return nil
}

func (c Check) httpConfigured() bool {
	return c.URL != "" || c.Method != "" || len(c.Status) > 0 || c.FollowRedirects || c.Match != nil || c.SkipVerify || c.Slow != nil || c.CertDays != nil
}

func (c Check) dnsConfigured() bool {
	return c.Server != "" || c.Query != "" || c.Type != "" || c.Expected != ""
}

func (m *Match) validate() error {
	if m == nil {
		return nil
	}
	if m.Expr == "" || len(m.Expr) > 512 || strings.ContainsRune(m.Expr, 0) {
		return errors.New("match expr")
	}
	switch m.Kind {
	case MatchSubstring:
		return nil
	case MatchRegex:
		if _, err := regexp.Compile(m.Expr); err != nil {
			return errors.New("match regex")
		}
		return nil
	default:
		return fmt.Errorf("match kind %q", m.Kind)
	}
}

func validCertDays(days CertDays) error {
	if math.IsNaN(days.Warn) || math.IsNaN(days.Critical) || math.IsInf(days.Warn, 0) || math.IsInf(days.Critical, 0) {
		return errors.New("certDays is not finite")
	}
	if days.Warn < 0 || days.Critical < 0 || days.Critical > days.Warn {
		return fmt.Errorf("certDays warn %v critical %v", days.Warn, days.Critical)
	}
	return nil
}

func validAbsPath(what, path string) error {
	if path == "" || len(path) > 256 || strings.ContainsRune(path, 0) || !strings.HasPrefix(path, "/") || filepath.Clean(path) != path {
		return fmt.Errorf("config: %s %q", what, path)
	}
	return nil
}

func validDNSServer(server string) error {
	if server == "" || len(server) > 253 {
		return fmt.Errorf("dns server %q", server)
	}
	host := server
	if h, port, err := net.SplitHostPort(server); err == nil {
		n, nerr := strconv.Atoi(port)
		if nerr != nil || n < 1 || n > 65535 || h == "" {
			return fmt.Errorf("dns server %q", server)
		}
		host = h
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	return validDNSName(host)
}

// Identity is the stable per-check label stored with the canonical IP.
// A configured name wins. An unnamed check uses fields that do not
// depend on list position: the URL for HTTP, and the query, type, and
// optional expected answer for DNS.
func (c Check) Identity() string {
	if name := strings.TrimSpace(c.Name); name != "" {
		return name
	}
	switch c.Kind {
	case KindHTTP:
		return strings.TrimSpace(c.URL)
	case KindDNS:
		qtype := strings.ToUpper(strings.TrimSpace(c.Type))
		if qtype == "" {
			qtype = DefaultDNSType
		}
		id := strings.TrimSpace(c.Query) + " " + qtype
		if expected := strings.TrimSpace(c.Expected); expected != "" {
			id += " " + expected
		}
		return id
	default:
		return ""
	}
}

// CollectorName is the scheduler, policy, and log name of this check.
// A named check keeps its configured name, which stays unique in the
// file. An unnamed check uses the host and Identity so two unnamed
// checks on different targets do not share a scheduler name.
func (c Check) CollectorName() string {
	if name := strings.TrimSpace(c.Name); name != "" {
		return name
	}
	host := strings.TrimSpace(checkHost(c))
	id := c.Identity()
	if host == "" {
		return id
	}
	if id == "" {
		return host
	}
	return host + " " + id
}

// HomeGraphAmbiguousError is a homeGraphs DNS or HTTP series that omits
// check while the target has more than one matching check. Load accepts
// that file so Barnacle can still boot. Validate, save, and
// barnacle check reject it.
type HomeGraphAmbiguousError struct {
	Target  string
	Metric  string
	Choices []string
}

func (e *HomeGraphAmbiguousError) Error() string {
	return fmt.Sprintf("config: homeGraphs series %s on %s needs check; choices: %s", e.Metric, e.Target, strings.Join(e.Choices, ", "))
}

func validDNSName(name string) error {
	if name == "" || len(name) > 253 {
		return fmt.Errorf("dns name %q", name)
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return fmt.Errorf("dns name %q", name)
	}
	for _, label := range strings.Split(trimmed, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("dns name %q", name)
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			default:
				return fmt.Errorf("dns name %q", name)
			}
		}
	}
	return nil
}
