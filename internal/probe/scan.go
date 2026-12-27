// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/preflight"
)

// scanTCP dials every port at once. Closed and filtered ports then cost
// about one connect timeout instead of one timeout per port.
func scanTCP(ctx context.Context, tr Transport, host string, ports []int) (map[int]bool, []Step, []string) {
	type result struct {
		port int
		open bool
		err  error
	}
	ch := make(chan result, len(ports))
	for _, port := range ports {
		go func(port int) {
			open, err := tr.TCPOpen(ctx, host, port)
			ch <- result{port: port, open: open, err: err}
		}(port)
	}
	got := make(map[int]result, len(ports))
	for range ports {
		item := <-ch
		got[item.port] = item
	}
	tcp := map[int]bool{}
	var steps []Step
	var detail []string
	for _, port := range ports {
		item := got[port]
		if item.err != nil {
			steps = append(steps, Step{Name: fmt.Sprintf("tcp/%d", port), Err: item.err.Error()})
			continue
		}
		tcp[port] = item.open
		if item.open {
			detail = append(detail, strconv.Itoa(port))
		}
	}
	return tcp, steps, detail
}

func snmpDetail(facts SNMPFacts) string {
	detail := facts.SysDescr
	if facts.SysName != "" {
		detail = facts.SysName + " " + detail
	}
	if facts.SysObjectID != "" {
		detail = strings.TrimSpace(detail + " " + facts.SysObjectID)
	}
	if facts.HostResources {
		detail = strings.TrimSpace(detail + " host-resources")
	}
	if n := len(facts.Interfaces); n > 0 {
		detail = strings.TrimSpace(fmt.Sprintf("%s %d interfaces: %s", detail, n, strings.Join(facts.Interfaces, ", ")))
	}
	return strings.TrimSpace(detail)
}

func tlsTypical(port int) bool {
	switch port {
	case 443, 8443, 8006, 9443:
		return true
	default:
		return false
	}
}

func httpSiteName(scheme string, port int, metrics bool) string {
	if metrics {
		return "metrics"
	}
	switch {
	case port == 80 && scheme == "http":
		return "http"
	case port == 443 && scheme == "https":
		return "https"
	case port == 8080 && scheme == "http":
		return "http-8080"
	case port == 8443 && scheme == "https":
		return "https-8443"
	default:
		return scheme + "-" + strconv.Itoa(port)
	}
}

func httpDetail(rawURL string, facts HTTPFacts) string {
	detail := fmt.Sprintf("%s status %d", rawURL, facts.Status)
	if facts.Server != "" {
		detail += " server " + facts.Server
	}
	if facts.Title != "" {
		detail += " title " + facts.Title
	}
	if facts.CertOK {
		detail += fmt.Sprintf(" cert %.0f days", facts.CertDays)
	}
	return detail
}

// probeHTTP tries the scheme that matches the port, then the other
// scheme, so an HTTPS-only or HTTP-only alternate port is still found.
func probeHTTP(ctx context.Context, tr Transport, host string, port int, path string, metrics bool) (name, rawURL string, facts HTTPFacts, err error) {
	primary, fallback := "http", "https"
	if tlsTypical(port) {
		primary, fallback = "https", "http"
	}
	if metrics {
		fallback = ""
	}
	try := func(scheme string) (HTTPFacts, error) {
		return tr.HTTP(ctx, httpURL(scheme, host, port, path))
	}
	facts, err = try(primary)
	scheme := primary
	if !httpOK(facts, err) && fallback != "" {
		altFacts, altErr := try(fallback)
		if httpOK(altFacts, altErr) {
			facts, err, scheme = altFacts, altErr, fallback
		}
	}
	return httpSiteName(scheme, port, metrics), httpURL(scheme, host, port, path), facts, err
}

func httpOK(facts HTTPFacts, err error) bool {
	return err == nil && facts.Err == "" && facts.Status > 0
}

func (r *Report) snmp(ctx context.Context, opt Options, portOpen bool) (SNMPFacts, bool) {
	ports := snmpPorts(ctx, opt.Host, opt.Config, portOpen)
	if len(ports) == 0 {
		r.step("snmp", "port closed", nil)
		return SNMPFacts{}, false
	}
	var facts SNMPFacts
	var last error
	for _, port := range ports {
		got, err := opt.Transport.SNMP(ctx, opt.Host, port, opt.Config)
		if err != nil {
			last = err
			continue
		}
		facts = got
		last = nil
		break
	}
	if last != nil && !portOpen {
		r.step("snmp", "", last)
		return SNMPFacts{}, false
	}
	ok := last == nil
	if last != nil {
		r.step("snmp", "port open", last)
		facts.Port = 161
		facts.Version = config.SNMPV2c
		facts.Community = "public"
	} else {
		r.step("snmp", snmpDetail(facts), nil)
	}
	if facts.Port == 0 {
		facts.Port = ports[0]
	}
	r.Suggestions = append(r.Suggestions, snmpSuggestion(r.Device, opt.Host, facts))
	return facts, ok
}

func (r *Report) ssh(ctx context.Context, opt Options, open bool) string {
	user, port, keyID := sshLogin(ctx, opt, r.Device)
	if !open && port != config.DefaultSSHPort {
		opened, err := opt.Transport.TCPOpen(ctx, opt.Host, port)
		if err != nil {
			r.step("ssh", "", err)
			return ""
		}
		open = opened
	}
	if !open {
		r.step("ssh", "port closed", nil)
		return ""
	}
	banner, err := opt.Transport.Banner(ctx, opt.Host, port)
	if err != nil {
		r.step("ssh", "port open", err)
		banner = ""
	} else {
		r.step("ssh", strings.TrimSpace(banner), nil)
	}
	sug := sshSuggestion(r.Device, opt.Host, banner, user, port, keyID)
	if opt.Signer != nil && opt.Runner != nil {
		timeout := 8 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			if remain := time.Until(deadline); remain < timeout {
				timeout = remain
			}
		}
		if timeout < time.Second {
			timeout = time.Second
		}
		pinned := opt.Pinned
		if pinned == "" {
			pinned = opt.HostKey
		}
		pf, pfErr := preflight.Run(ctx, opt.Runner, preflight.Request{
			Address: opt.Host,
			Port:    port,
			User:    user,
			Profile: sug.Target.SSH.Profile,
			Signer:  opt.Signer,
			Public:  opt.Public,
			Timeout: timeout,
			Pinned:  pinned,
		})
		if pfErr != nil {
			sug.Blocked = pfErr.Error()
			r.step("preflight", "", pfErr)
		} else {
			sug.Preflight = &pf
			sug.Target.SSH.HostKey = pf.Pin
			if err := ssh.Confirm(opt.Pinned, opt.HostKey, pf.Pin); err != nil {
				sug.Blocked = "confirm the host key fingerprint " + pf.Pin + " before saving"
				sug.Target.SSH.HostKey = ""
			} else if err := preflight.AllowSave(pf, true); err != nil {
				sug.Blocked = err.Error()
			}
			r.step("preflight", pf.Pin, nil)
		}
	} else {
		sug.Blocked = "add an SSH key and run preflight before saving"
	}
	r.Suggestions = append(r.Suggestions, sug)
	return banner
}

type httpHit struct {
	name  string
	url   string
	port  int
	facts HTTPFacts
	err   error
}

func httpHints(hits []httpHit) []parse.HTTPHint {
	var pages []parse.HTTPHint
	for _, got := range hits {
		if httpOK(got.facts, got.err) {
			pages = append(pages, parse.HTTPHint{Server: got.facts.Server, Title: got.facts.Title})
		}
	}
	return pages
}

func (r *Report) http(ctx context.Context, opt Options, tcp map[int]bool) []httpHit {
	type webSite struct {
		port    int
		path    string
		metrics bool
	}
	var sites []webSite
	for _, port := range webPorts {
		if tcp[port] {
			sites = append(sites, webSite{port: port, path: "/"})
		}
	}
	if tcp[9100] {
		sites = append(sites, webSite{port: 9100, path: "/metrics", metrics: true})
	}
	hits := make([]httpHit, len(sites))
	var wg sync.WaitGroup
	for i, item := range sites {
		wg.Add(1)
		go func(i int, item webSite) {
			defer wg.Done()
			name, rawURL, facts, err := probeHTTP(ctx, opt.Transport, opt.Host, item.port, item.path, item.metrics)
			hits[i] = httpHit{name: name, url: rawURL, port: item.port, facts: facts, err: err}
		}(i, item)
	}
	wg.Wait()
	var found []string
	for _, got := range hits {
		detail := httpDetail(got.url, got.facts)
		if got.err != nil {
			r.step("http/"+got.name, detail, got.err)
		} else if got.facts.Err != "" {
			r.step("http/"+got.name, detail, errors.New(got.facts.Err))
		} else {
			r.step("http/"+got.name, detail, nil)
		}
		found = append(found, got.name)
		r.Suggestions = append(r.Suggestions, httpSuggestion(r.Device, got.name, got.url, got.facts))
	}
	if len(found) == 0 {
		r.step("http", "no open http port", nil)
		return nil
	}
	r.step("http", strings.Join(found, ","), nil)
	return hits
}

func (r *Report) dns(ctx context.Context, opt Options, open bool) {
	if !open {
		r.step("dns", "port closed", nil)
		return
	}
	ok, err := opt.Transport.DNS(ctx, opt.Host)
	if err != nil {
		r.step("dns", "", err)
		return
	}
	if !ok {
		r.step("dns", "no answer", nil)
		return
	}
	r.step("dns", "resolver answered", nil)
	r.Suggestions = append(r.Suggestions, dnsSuggestion(r.Device, opt.Host))
}

func (r *Report) starlink(ctx context.Context, opt Options) bool {
	addr := opt.StarlinkAddr
	if addr == "" {
		addr = StarlinkAddr
	}
	ok, err := opt.Transport.Starlink(ctx, addr)
	if err != nil {
		r.step("starlink", addr, err)
		return false
	}
	if !ok {
		r.step("starlink", addr+" no dish", nil)
		return false
	}
	r.step("starlink", "Starlink device present", nil)
	r.Suggestions = append(r.Suggestions, starlinkSuggestion())
	return true
}

// identify records vendor, model, and device type from the facts the
// scan already collected. An unmatched device stays unidentified.
// Starlink identity applies only when the scanned host is the dish.
func (r *Report) identify(opt Options, facts SNMPFacts, snmpOK bool, banner string, pages []parse.HTTPHint, starlinkOK bool) {
	in := parse.IdentityFacts{SSHBanner: banner, HTTP: pages}
	if snmpOK {
		in.SysDescr = facts.SysDescr
		in.SysObjectID = facts.SysObjectID
	}
	if starlinkOK && starlinkScanHost(opt) {
		in.Starlink = true
	}
	r.Identity = parse.IdentifyDevice(in)
	r.step("identify", r.Identity.Summary(), nil)
}

func starlinkScanHost(opt Options) bool {
	addr := opt.StarlinkAddr
	if addr == "" {
		addr = StarlinkAddr
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if sameHost(opt.Host, host) {
		return true
	}
	want, err := model.CanonicalIP(strings.TrimSpace(opt.Host))
	if err != nil {
		return false
	}
	got, err := model.CanonicalIP(strings.TrimSpace(host))
	return err == nil && got == want
}

func snmpPorts(ctx context.Context, host string, cfg config.Config, portOpen bool) []int {
	var ports []int
	if portOpen {
		ports = append(ports, config.DefaultSNMPPort)
	}
	seen := map[int]bool{config.DefaultSNMPPort: portOpen}
	for _, target := range cfg.Targets {
		if target.SNMP == nil || !hostMatchesTarget(ctx, host, target) {
			continue
		}
		port := target.SNMP.Port
		if port == 0 {
			port = config.DefaultSNMPPort
		}
		if seen[port] {
			continue
		}
		seen[port] = true
		ports = append(ports, port)
	}
	return ports
}

func sameHost(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// hostMatchesTarget reports whether host is the configured address of
// target. Canonical IP spellings of the same address match. A scan
// locked to the canonical IP also matches a target whose address is a
// hostname that resolves to that IP, so the saved SNMP port is used.
func hostMatchesTarget(ctx context.Context, host string, target config.Target) bool {
	if sameHost(target.Address, host) {
		return true
	}
	want := targetIdentity(ctx, host)
	got := targetIdentity(ctx, target.Address)
	return want != "" && want == got
}

func targetIdentity(ctx context.Context, address string) string {
	if ip := collect.LiteralIdentity(address); ip != "" {
		return ip
	}
	ip, err := collect.ResolveIdentity(ctx, address, nil)
	if err != nil {
		return ""
	}
	return ip
}

func deviceName(host, reverse string) string {
	raw := strings.TrimSuffix(reverse, ".")
	if raw == "" {
		raw = host
	}
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-.")
	if name == "" || name == config.HostName {
		name = "device"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}
