// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package probe discovers monitors for one host (requirement 9).
//
// Run walks the steps in requirement 9.2 and returns suggested monitors
// as checkboxes. It does not write the config. The caller merges the
// checked suggestions and saves through internal/config. Network, SNMP,
// and time sit behind Transport so tests pass a fake. SSH preflight is
// the same internal/preflight used before a monitor is saved.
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
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/preflight"
	gossh "golang.org/x/crypto/ssh"
)

const (
	// DefaultTimeout bounds one probe.
	DefaultTimeout = 15 * time.Second
	// StarlinkAddr is the dish gRPC endpoint from requirement 9.2.
	StarlinkAddr = "192.168.100.1:9200"
	// RateWindow is the per-host gap between probes.
	RateWindow = 10 * time.Second

	// Starting thresholds. They are off until the operator checks the box.
	latencyWarn = 50
	latencyCrit = 200
	lossWarn    = 5
	lossCrit    = 20
	bwWarn      = 1_000_000
	bwCrit      = 10_000_000
	slowWarn    = 500
	slowCrit    = 2000
	certWarn    = 30
	certCrit    = 7

	// maxIfaces caps the SNMP interface walk so a huge table cannot
	// spend the 15s probe budget. The scan still lists every name up
	// to this cap.
	maxIfaces = 64
)

// TCPPorts and UDPPorts are the ports the scan tries. The v0.2.0 list
// from requirement 9.2 is kept. Alternate web ports used by network
// devices, appliances, and homelab UIs are added for O3-2.
//
// Alternate web ports: 3000, 5000, 8000, 8006, 8080, 8081, 8443, 8888,
// 9000, 9090, 9443. TCP connects run concurrently with a short timeout
// so closed or filtered ports do not spend the probe budget.
var (
	TCPPorts = []int{22, 53, 80, 443, 3000, 5000, 8000, 8006, 8080, 8081, 8443, 8888, 9000, 9090, 9100, 9200, 9443}
	UDPPorts = []int{161, 53}
	// WebPorts are the HTTP/HTTPS ports probed when TCP reports them open.
	WebPorts = []int{80, 443, 3000, 5000, 8000, 8006, 8080, 8081, 8443, 8888, 9000, 9090, 9443}
)

// ErrLimited is returned when a probe for the same host is requested
// again before RateWindow has elapsed.
var ErrLimited = errors.New("probe: rate limited")

// SNMPFacts is what an agent returned. Passwords are not part of the
// suggestion shown to the browser; they stay on the in-memory suggestion
// so a checked box can be saved.
type SNMPFacts struct {
	SysDescr      string
	SysObjectID   string
	SysName       string
	Interfaces    []string
	Indexes       []int
	HostResources bool
	Port          int
	Version       string
	Community     string
	User          string
	AuthProtocol  string
	AuthPass      string
	PrivProtocol  string
	PrivPass      string
}

// HTTPFacts is one HTTP or HTTPS response. Body is the truncated
// response kept for device-specific checks. It is not written to HTML.
type HTTPFacts struct {
	Status   int
	Server   string
	Title    string
	CertDays float64
	CertOK   bool
	Err      string
	Body     string `json:"-"`
}

// SNMPValue is one targeted SNMP GET result. OK is false for
// NoSuchObject, NoSuchInstance, and other missing values.
type SNMPValue struct {
	OID    string
	Text   string
	Uint   uint64
	OK     bool
	IsText bool
}

// StarlinkStatus is the read-only dish get_status facts. Secrets and
// location are not part of this value.
type StarlinkStatus struct {
	HardwareVersion     string
	SoftwareVersion     string
	State               string
	UptimeS             uint64
	CurrentlyObstructed bool
	FractionObstructed  float64
	PopPingLatencyMs    float64
	PopPingDropRate     float64
}

// DeviceFact is one named value from a device-specific check.
type DeviceFact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DeviceCheck is one read-only check run after identification.
// Status is ok, unsupported, error, or timeout. Facts never include
// SNMP communities, v3 passwords, or SSH keys.
type DeviceCheck struct {
	Name   string       `json:"name"`
	Family string       `json:"family"`
	Status string       `json:"status"`
	OK     bool         `json:"ok"`
	Detail string       `json:"detail,omitempty"`
	Facts  []DeviceFact `json:"facts,omitempty"`
	Err    string       `json:"err,omitempty"`
}

// Transport is the network used by a probe. The live implementation dials.
// Tests pass a fake.
type Transport interface {
	Ping(ctx context.Context, host string) (parse.Burst, error)
	Reverse(ctx context.Context, host string) (string, error)
	TCPOpen(ctx context.Context, host string, port int) (bool, error)
	UDPOpen(ctx context.Context, host string, port int, cfg config.Config) (bool, error)
	SNMP(ctx context.Context, host string, port int, cfg config.Config) (SNMPFacts, error)
	Banner(ctx context.Context, host string, port int) (string, error)
	HTTP(ctx context.Context, rawURL string) (HTTPFacts, error)
	DNS(ctx context.Context, server string) (bool, error)
	Starlink(ctx context.Context, addr string) (bool, error)
	SNMPGet(ctx context.Context, host string, port int, facts SNMPFacts, oids []string) ([]SNMPValue, error)
	SNMPCounters(ctx context.Context, host string, port int, facts SNMPFacts, ifaces []snmp.Iface) ([]snmp.IfaceCounters, error)
	StarlinkStatus(ctx context.Context, addr string) (StarlinkStatus, error)
}

// Options is one requested probe.
type Options struct {
	Host         string
	Config       config.Config
	Transport    Transport
	Runner       ssh.Runner
	Signer       gossh.Signer
	Public       string
	KeyID        string
	Timeout      time.Duration
	StarlinkAddr string
	// Pinned is the stored host-key fingerprint for this address, if any.
	Pinned string
	// HostKey is the fingerprint the operator confirmed for a first pin.
	HostKey string
}

// Step is one line of the probe log.
type Step struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Err    string `json:"err,omitempty"`
}

// ThresholdOffer is the starting-threshold checkbox on a suggestion.
type ThresholdOffer struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Suggestion is one monitor the operator can add.
type Suggestion struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Title     string            `json:"title"`
	Detail    string            `json:"detail"`
	Device    string            `json:"device"`
	Threshold *ThresholdOffer   `json:"threshold,omitempty"`
	Preflight *preflight.Report `json:"preflight,omitempty"`
	Blocked   string            `json:"blocked,omitempty"`
	Target    config.Target     `json:"-"`
	Check     *config.Check     `json:"-"`
	Starlink  bool              `json:"-"`
}

// DeviceIdentity is the vendor, model, and device type matched from
// scan facts. It stays in memory on the report for O3-3. Config and
// the Pebble schema are unchanged.
type DeviceIdentity = parse.DeviceIdentity

// Report is the probe result. Suggestions are not saved.
// DeviceChecks stay in memory for O3-5. Config and the Pebble schema
// are unchanged.
type Report struct {
	Host         string           `json:"host"`
	Device       string           `json:"device"`
	Identity     DeviceIdentity   `json:"identity"`
	DeviceChecks []DeviceCheck    `json:"deviceChecks,omitempty"`
	Interfaces   []snmp.IfaceRate `json:"interfaces,omitempty"`
	Steps        []Step           `json:"steps"`
	Suggestions  []Suggestion     `json:"suggestions"`
	// SNMP is the agent facts from this walk, including credentials
	// used for a later counter read. It is not written to JSON or HTML.
	SNMP *SNMPFacts `json:"-"`
}

// Run executes the probe steps. A failed step is recorded and the walk
// continues. A nil transport is an error.
func Run(ctx context.Context, opt Options) (Report, error) {
	if opt.Transport == nil {
		return Report{}, errors.New("probe: no transport")
	}
	if opt.Host == "" {
		return Report{}, errors.New("probe: empty host")
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	report := Report{Host: opt.Host}
	rev, revErr := opt.Transport.Reverse(ctx, opt.Host)
	if revErr != nil {
		report.step("reverse", "", revErr)
	} else {
		report.step("reverse", rev, nil)
	}
	report.Device = deviceName(opt.Host, rev)

	burst, err := opt.Transport.Ping(ctx, opt.Host)
	if err != nil {
		report.step("ping", "", err)
	} else if burst.Reachable {
		report.step("ping", fmt.Sprintf("reachable avg %.1f ms", burst.Avg), nil)
		report.Suggestions = append(report.Suggestions, pingSuggestion(report.Device, opt.Host))
	} else {
		report.step("ping", "no reply", nil)
	}

	tcp, tcpSteps, tcpDetail := scanTCP(ctx, opt.Transport, opt.Host, TCPPorts)
	report.Steps = append(report.Steps, tcpSteps...)
	report.step("tcp", strings.Join(tcpDetail, ","), nil)

	udp := map[int]bool{}
	var udpDetail []string
	for _, port := range UDPPorts {
		open, openErr := opt.Transport.UDPOpen(ctx, opt.Host, port, opt.Config)
		if openErr != nil {
			report.step(fmt.Sprintf("udp/%d", port), "", openErr)
			continue
		}
		udp[port] = open
		if open {
			udpDetail = append(udpDetail, fmt.Sprintf("%d", port))
		}
	}
	report.step("udp", strings.Join(udpDetail, ","), nil)

	snmpFacts, snmpOK := report.snmp(ctx, opt, udp[161])
	if snmpOK {
		held := snmpFacts
		report.SNMP = &held
	}
	banner := report.ssh(ctx, opt, tcp[22])
	hits := report.http(ctx, opt, tcp)
	report.dns(ctx, opt, udp[53] || tcp[53])
	starlinkOK := report.starlink(ctx, opt)
	report.identify(opt, snmpFacts, snmpOK, banner, httpHints(hits), starlinkOK)
	report.deviceChecks(ctx, opt, snmpFacts, snmpOK, hits, starlinkOK)
	return report, nil
}

func (r *Report) step(name, detail string, err error) {
	st := Step{Name: name, Detail: detail}
	if err != nil {
		st.Err = err.Error()
	}
	r.Steps = append(r.Steps, st)
}

// AddStep records one scan or probe step. The on-demand scan uses it
// after the walk to note interface rate sampling.
func (r *Report) AddStep(name, detail string, err error) {
	r.step(name, detail, err)
}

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
	ports := snmpPorts(opt.Host, opt.Config, portOpen)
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
	user, port, keyID := sshLogin(opt, r.Device)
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
	for _, port := range WebPorts {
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

func snmpPorts(host string, cfg config.Config, portOpen bool) []int {
	var ports []int
	if portOpen {
		ports = append(ports, config.DefaultSNMPPort)
	}
	seen := map[int]bool{config.DefaultSNMPPort: portOpen}
	for _, target := range cfg.Targets {
		if target.SNMP == nil || !hostMatchesTarget(host, target) {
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
func hostMatchesTarget(host string, target config.Target) bool {
	if sameHost(target.Address, host) {
		return true
	}
	want := targetIdentity(host)
	got := targetIdentity(target.Address)
	return want != "" && want == got
}

func targetIdentity(address string) string {
	if ip := collect.LiteralIdentity(address); ip != "" {
		return ip
	}
	ip, err := collect.ResolveIdentity(context.Background(), address, nil)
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

// ifaceIdent turns an SNMP ifName or ifDescr into a config interface
// name, unique within used. The original name is kept when it already
// passes config.ValidIface. Otherwise only disallowed characters are
// rewritten. Index is used only when the sanitized name would otherwise
// be empty.
func ifaceIdent(raw string, index int, used map[string]struct{}) string {
	name := strings.TrimSpace(raw)
	if config.ValidIface(name) != nil {
		name = sanitizeIface(name)
	}
	if name == "" {
		if index > 0 {
			name = "if" + strconv.Itoa(index)
		} else {
			name = "iface"
		}
	}
	if len(name) > config.MaxIfaceName {
		name = clipIface(name, config.MaxIfaceName)
	}
	if config.ValidIface(name) != nil {
		name = sanitizeIface(name)
		if name == "" {
			name = "iface"
		}
	}
	base := name
	for n := 2; ; n++ {
		if _, ok := used[name]; !ok {
			used[name] = struct{}{}
			return name
		}
		suffix := "-" + strconv.Itoa(n)
		stem := base
		if keep := config.MaxIfaceName - len(suffix); len(stem) > keep {
			stem = clipIface(stem, keep)
		}
		if stem == "" {
			stem = "if"
		}
		name = stem + suffix
	}
}

func sanitizeIface(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if ifaceKeep(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := b.String()
	for strings.Contains(name, "//") {
		name = strings.ReplaceAll(name, "//", "/")
	}
	name = strings.Trim(name, "/")
	if name == "" {
		return ""
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "." || part == ".." || part == "" {
			parts[i] = "-"
		}
	}
	name = strings.Join(parts, "/")
	name = strings.Trim(name, "-.")
	if len(name) > config.MaxIfaceName {
		name = clipIface(name, config.MaxIfaceName)
	}
	return name
}

func ifaceKeep(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '+':
		return true
	default:
		return false
	}
}

func clipIface(name string, max int) string {
	if max < 1 {
		return "if"
	}
	if len(name) > max {
		name = name[:max]
	}
	name = strings.Trim(name, "/-.")
	for strings.Contains(name, "//") {
		name = strings.ReplaceAll(name, "//", "/")
	}
	if name == "" {
		return "if"
	}
	return name
}

func pingSuggestion(device, host string) Suggestion {
	return Suggestion{
		ID:     "ping",
		Kind:   "ping",
		Title:  "Ping " + host,
		Detail: "fping reachability",
		Device: device,
		Threshold: &ThresholdOffer{
			ID:    "ping-threshold",
			Label: "starting latency and loss thresholds",
		},
		Target: config.Target{Name: device, Address: host},
	}
}

func snmpSuggestion(device, host string, facts SNMPFacts) Suggestion {
	ifaces := facts.Interfaces
	indexes := facts.Indexes
	if len(ifaces) == 0 {
		ifaces = []string{"eth0"}
		indexes = nil
	}
	if len(ifaces) > 8 {
		ifaces = ifaces[:8]
		if len(indexes) > 8 {
			indexes = indexes[:8]
		}
	}
	snmp := &config.SNMP{
		Port:         facts.Port,
		Version:      facts.Version,
		Community:    facts.Community,
		User:         facts.User,
		AuthProtocol: facts.AuthProtocol,
		AuthPass:     facts.AuthPass,
		PrivProtocol: facts.PrivProtocol,
		PrivPass:     facts.PrivPass,
	}
	used := map[string]struct{}{}
	for i, name := range ifaces {
		index := 0
		if i < len(indexes) {
			index = indexes[i]
		}
		snmp.Interfaces = append(snmp.Interfaces, config.Interface{
			Name: ifaceIdent(name, index, used), Index: index,
		})
	}
	if snmp.Version == "" {
		snmp.Version = config.SNMPV2c
	}
	if snmp.Port == 0 {
		snmp.Port = config.DefaultSNMPPort
	}
	if snmp.Version == config.SNMPV2c && snmp.Community == "" {
		snmp.Community = "public"
	}
	detail := facts.SysDescr
	if detail == "" {
		detail = fmt.Sprintf("UDP %d", snmp.Port)
	}
	return Suggestion{
		ID:     "snmp",
		Kind:   "snmp",
		Title:  "SNMP " + host,
		Detail: detail,
		Device: device,
		Threshold: &ThresholdOffer{
			ID:    "snmp-threshold",
			Label: "starting bandwidth threshold",
		},
		Target: config.Target{Name: device, Address: host, SNMP: snmp},
	}
}

// sshLogin is the login the probe should try. A target whose address is
// the scanned host keeps its saved user, port, and key. A reverse-DNS
// name match is the fallback. A new host uses the barnacle account on
// port 22 and the key the caller supplied.
func sshLogin(opt Options, device string) (user string, port int, keyID string) {
	user = "barnacle"
	port = config.DefaultSSHPort
	keyID = opt.KeyID
	var named, addressed *config.SSH
	for i := range opt.Config.Targets {
		target := opt.Config.Targets[i]
		if target.SSH == nil {
			continue
		}
		if addressed == nil && hostMatchesTarget(opt.Host, target) {
			addressed = target.SSH
		}
		if named == nil && target.Name == device {
			named = target.SSH
		}
	}
	ssh := addressed
	if ssh == nil {
		ssh = named
	}
	if ssh == nil {
		return user, port, keyID
	}
	if ssh.User != "" {
		user = ssh.User
	}
	if ssh.Port != 0 {
		port = ssh.Port
	}
	if ssh.KeyID != "" {
		keyID = ssh.KeyID
	}
	return user, port, keyID
}

func sshSuggestion(device, host, banner, user string, port int, keyID string) Suggestion {
	profile := config.ProfileLinux
	low := strings.ToLower(banner)
	switch {
	case strings.Contains(low, "windows"):
		profile = config.ProfileWindows
	case strings.Contains(low, "darwin"):
		profile = config.ProfileMacOS
	}
	if port == 0 {
		port = config.DefaultSSHPort
	}
	return Suggestion{
		ID:     "ssh",
		Kind:   "ssh",
		Title:  "SSH " + host,
		Detail: strings.TrimSpace(banner),
		Device: device,
		Target: config.Target{
			Name: device, Address: host,
			SSH: &config.SSH{
				User: user, Port: port, KeyID: keyID, Profile: profile,
			},
		},
	}
}

// httpURL builds an HTTP or HTTPS URL. IPv6 literals are bracketed so
// url.Parse and validateHTTP accept them. Default ports are left off.
func httpURL(scheme, host string, port int, path string) string {
	authority := bracketHost(host)
	if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) {
		authority = net.JoinHostPort(host, fmt.Sprintf("%d", port))
	}
	return scheme + "://" + authority + path
}

func bracketHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func httpSuggestion(device, name, rawURL string, facts HTTPFacts) Suggestion {
	check := config.Check{
		Name:    device + "-" + name,
		Kind:    config.KindHTTP,
		URL:     rawURL,
		Display: config.DisplayStatus,
	}
	// Probe records certificate facts over a skip-verify fetch, but the
	// saved check verifies TLS unless the operator turns skipVerify on.
	sug := Suggestion{
		ID:     "http-" + name,
		Kind:   "http",
		Title:  rawURL,
		Detail: fmt.Sprintf("status %d", facts.Status),
		Device: device,
		Check:  &check,
		Threshold: &ThresholdOffer{
			ID:    "http-" + name + "-threshold",
			Label: "starting response-time threshold",
		},
	}
	if facts.CertOK {
		sug.Detail = fmt.Sprintf("status %d, certificate %.0f days", facts.Status, facts.CertDays)
	}
	return sug
}

func dnsSuggestion(device, host string) Suggestion {
	return Suggestion{
		ID:     "dns",
		Kind:   "dns",
		Title:  "DNS " + host,
		Detail: "resolver check for example.com",
		Device: device,
		Check: &config.Check{
			Name: device + "-dns", Kind: config.KindDNS, Server: host,
			Query: "example.com", Display: config.DisplayStatus,
		},
	}
}

func starlinkSuggestion() Suggestion {
	return Suggestion{
		ID:       "starlink",
		Kind:     "starlink",
		Title:    "Starlink device present",
		Detail:   StarlinkAddr,
		Device:   "starlink",
		Starlink: true,
		Target:   config.Target{Name: "starlink", Address: "192.168.100.1"},
	}
}
