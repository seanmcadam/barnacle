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
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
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
