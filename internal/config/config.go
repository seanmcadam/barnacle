// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package config loads, saves, and validates Barnacle's JSON config.
//
// The file is pretty-printed (requirement 4.5): two-space indentation from
// json.MarshalIndent, field order from these struct definitions, and one
// trailing newline. Open writes the blank default when the file is missing
// and leaves an existing file untouched (requirement 4.3). An empty
// storagePath means metric storage is ephemeral (requirement 3.2). An empty
// notifier is null. An empty auth mode is none. An empty listen address
// is :8080. An empty graphRenderer is native. An empty retention keeps
// raw metrics for 90 days and logs, traps, and alerts for 30 days. An
// empty target display is
// status, a bingo tile and not a home graph. Each target is one monitored
// unit. Ping, SNMP, SSH, and the DNS and HTTP checks for that address
// live on the entry. A v0.2.0 file still has a top-level checks array;
// Unmarshal folds those checks onto the matching entry and does not
// rewrite the file. The next Save writes the per-IP shape. Host stats,
// Starlink, syslog, and the trap listener stay top-level. homeGraphs,
// when present, is the homepage graph groups. homeGraphOrder, when
// present, is the homepage latency and bandwidth graph order. This
// package does not open a store or run a collector.

package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/timefmt"
)

const (
	// Dir is the config directory (requirement 4.4).
	// Key files live under Dir. Moving the root is this constant plus the
	// mount check.
	Dir = "/config"
	// FileName is the JSON file inside Dir.
	FileName = "config.json"
	// KeysDirName is the private-key directory inside Dir (requirement 5.5.3).
	KeysDirName = "keys"
	// DefaultPath is the config file when BARNACLE_CONFIG is unset.
	DefaultPath = Dir + "/" + FileName
	// DefaultKeysPath is the key directory under the default root.
	DefaultKeysPath = Dir + "/" + KeysDirName

	// ModeKeystore stores private keys as files and keeps only key ids here.
	ModeKeystore = "keystore"
	// ModeInline stores private keys in this JSON file. It requires InlineAck.
	ModeInline = "inline"

	// NotifierNull drops alerts. It is the only backend, and the default.
	NotifierNull = "null"
	// AuthNone accepts every request. It is the default.
	AuthNone = "none"
	// AuthLocal is bcrypt passwords and a session cookie.
	AuthLocal = "local"
	// DefaultListen is the HTTP address when listen is empty.
	DefaultListen = ":8080"
	// DefaultInterval is the scheduler period when interval is empty.
	DefaultInterval = "30s"
	// MinInterval is the shortest poll period. One second stays well
	// under the 2-hour Gorilla chunk capacity of 65536 points.
	MinInterval = time.Second
	// DefaultMetricsRetention is how long raw samples and rollups are kept.
	DefaultMetricsRetention = "90d"
	// DefaultEventsRetention is how long logs, traps, and alerts are kept.
	DefaultEventsRetention = "30d"
	// DefaultPingCount is the fping -C probe count.
	DefaultPingCount = 5
	// DefaultPingPeriod is the gap between probes in one burst.
	DefaultPingPeriod = "200ms"
	// DefaultPingTimeout is the per-probe fping timeout.
	DefaultPingTimeout = "500ms"
	// DefaultDownAfter is N, consecutive failures before a target is down.
	DefaultDownAfter = 3
	// DefaultUpAfter is M, consecutive successes before a target is up.
	DefaultUpAfter = 2

	// RendererNative draws charts in the page. It is the default.
	RendererNative = "native"
	// RendererGrafana embeds Grafana d-solo panels.
	RendererGrafana = "grafana"

	// DisplayStatus is a bingo tile and not a home graph. It is the default.
	DisplayStatus = "status"
	// DisplayGraph draws the target's saved metrics on the matching home graph.
	DisplayGraph = "graph"

	// UplinkMin is the minimum RTT series on the uplink graph.
	UplinkMin = "min"
	// UplinkAvg is the average RTT series on the uplink graph.
	UplinkAvg = "avg"
	// UplinkMax is the maximum RTT series on the uplink graph.
	UplinkMax = "max"
	// UplinkLoss is the loss series on the uplink graph.
	UplinkLoss = "loss"

	// IfaceIn is inbound octets per second on the bandwidth graph.
	IfaceIn = "in"
	// IfaceOut is outbound octets per second on the bandwidth graph.
	IfaceOut = "out"

	// DefaultGrafanaOrg is the Grafana organization when orgId is empty.
	DefaultGrafanaOrg = 1
	// DefaultDashboardUID is the provisioned traffic dashboard.
	DefaultDashboardUID = "barnacle"
	// DefaultSNMPPort is the agent port when port is empty.
	DefaultSNMPPort = 161
	// SNMPV2c is community SNMP.
	SNMPV2c = "2c"
	// SNMPV3 is user-based SNMP.
	SNMPV3 = "3"
	// DefaultSNMPTimeout is one request timeout.
	DefaultSNMPTimeout = "2s"
	// DefaultSNMPRetries is the retry count when retries is empty.
	DefaultSNMPRetries = 1

	// ProfileLinux collects /proc and df -P.
	ProfileLinux = "linux"
	// ProfileMacOS collects sysctl, vm_stat, df, and netstat -ib.
	ProfileMacOS = "macos"
	// ProfileWindows collects PowerShell Get-CimInstance.
	ProfileWindows = "windows"
	// DefaultSSHPort is the SSH port when port is empty.
	DefaultSSHPort = 22
	// DefaultSSHTimeout is one SSH dial and command budget.
	DefaultSSHTimeout = "10s"
	// DefaultSMARTInterval is the SMART poll period when interval is empty.
	DefaultSMARTInterval = "1h"

	// KindDNS is a DNS check.
	KindDNS = "dns"
	// KindHTTP is an HTTP or HTTPS check.
	KindHTTP = "http"
	// KindPing is a ping target on the bingo board.
	KindPing = "ping"
	// KindHost is the local host tile.
	KindHost = "host"
	// HostName is the scheduler name of the host collector.
	HostName = "host"

	// DefaultProcPath is the /proc root when host.proc is empty.
	DefaultProcPath = "/proc"
	// DefaultSysPath is the /sys root when host.sys is empty.
	DefaultSysPath = "/sys"
	// DefaultCheckTimeout is the DNS and HTTP timeout when timeout is empty.
	DefaultCheckTimeout = "5s"
	// DefaultDNSType is the record type when type is empty.
	DefaultDNSType = "A"
	// DefaultHTTPMethod is the method when method is empty.
	DefaultHTTPMethod = "GET"

	// DefaultSyslogUDP is the UDP listen address when syslog.udp is empty.
	DefaultSyslogUDP = ":514"
	// DefaultSyslogTCP is the TCP listen address when syslog.tcp is empty.
	DefaultSyslogTCP = ":514"
	// DefaultTrapListen is the UDP listen address when traps.listen is empty.
	DefaultTrapListen = ":162"

	// MatchSubstring passes when the body contains the expression.
	MatchSubstring = "substring"
	// MatchRegex passes when the body matches a RE2 expression.
	MatchRegex = "regex"
)

// Config is the on-disk configuration.
// Field order is the pretty-JSON order.
type Config struct {
	// StoragePath is the on-disk metric store. Empty means ephemeral.
	// The store is not opened here.
	StoragePath string `json:"storagePath"`
	// Timezone is an IANA name. Empty uses the host zone (requirement 8.5).
	Timezone string `json:"timezone"`
	// Clock is timefmt.Hour24 or timefmt.Hour12.
	Clock string `json:"clock"`
	// KeyStore is how SSH private keys are stored (requirement 5.5.3).
	KeyStore KeyStoreConfig `json:"keyStore"`
	// Notifier selects the notification backend. Empty means null.
	Notifier string `json:"notifier"`
	// Auth selects the authentication backend. Empty means none.
	Auth AuthConfig `json:"auth"`
	// Listen is the HTTP address. Empty means DefaultListen.
	Listen string `json:"listen"`
	// SecureCookies marks CSRF, session, and graph cookies Secure even
	// when this process speaks plain HTTP, for a TLS reverse proxy.
	SecureCookies bool `json:"secureCookies,omitempty"`
	// Interval is how often the scheduler polls. Empty means DefaultInterval.
	Interval string `json:"interval"`
	// Retention is how long samples and events stay in the store.
	// Empty fields mean 90d for metrics and 30d for logs, traps, and alerts.
	Retention Retention `json:"retention"`
	// Ping is the fping burst used for every target.
	Ping Ping `json:"ping"`
	// GraphRenderer is native or grafana. Empty means native.
	GraphRenderer string `json:"graphRenderer"`
	// Grafana is the d-solo embed target. It is not part of the Barnacle image.
	Grafana Grafana `json:"grafana"`
	// Host is the machine Barnacle is running on. Disabled until the
	// operator turns it on. Inside a container, proc and sys point at the
	// host bind mounts when those mounts are enabled.
	Host Host `json:"host"`
	// Targets are one monitored unit per address. Ping, SNMP, SSH, and
	// the DNS and HTTP checks collected on that address live on the entry.
	Targets []Target `json:"targets"`
	// Starlink are dish gRPC collectors. Each dish is its own named target.
	Starlink []StarlinkDish `json:"starlink"`
	// Syslog receives RFC 3164 and RFC 5424. A missing enabled flag means on.
	Syslog Syslog `json:"syslog"`
	// Traps receives SNMP notifications. A missing enabled flag means off
	// until a community or SNMPv3 user is configured.
	// This is the global listener. It is not per-target trap association.
	Traps Traps `json:"traps"`
	// Rules are log and trap alert rules. None are built in.
	Rules []Rule `json:"rules"`
	// HomeGraphs is the homepage graph groups. Nil means the block is
	// absent, which is valid. The page that draws the groups is separate.
	HomeGraphs *HomeGraphs `json:"homeGraphs,omitempty"`
	// HomeGraphOrder is the homepage latency and bandwidth graph order.
	// Each entry is uplink-<schedule> or bandwidth-<schedule>. Empty
	// keeps targets order, uplink then bandwidth for each target.
	HomeGraphOrder []string `json:"homeGraphOrder,omitempty"`
	// Probe restricts probe, scan, preflight, and install targets.
	// An empty allowCidrs list leaves LAN discovery unrestricted.
	// omitzero drops the object when the list is empty. omitempty does
	// not, because Probe is a struct value rather than a pointer.
	Probe Probe `json:"probe,omitzero"`
}

// Probe is the optional outbound discovery allow-list.
type Probe struct {
	AllowCIDRs []string `json:"allowCidrs,omitempty"`
}

// IsZero reports whether the probe allow-list is empty. encoding/json
// omitzero uses this so a blank Probe does not write "probe": {}.
func (p Probe) IsZero() bool {
	return len(p.AllowCIDRs) == 0
}

// Retention is the store lifetime. Metrics covers raw samples and rollups.
// Events covers logs, traps, and alerts. Values are Go durations, or a
// day count with a d suffix such as 90d.
type Retention struct {
	Metrics string `json:"metrics"`
	Events  string `json:"events"`
}

// Syslog is the inbound syslog receiver (requirement 12.1).
type Syslog struct {
	Enabled *bool  `json:"enabled"`
	UDP     string `json:"udp"`
	TCP     string `json:"tcp"`
}

// On reports whether the receiver should bind.
func (s Syslog) On() bool { return s.Enabled != nil && *s.Enabled }

// Traps is the inbound SNMP trap receiver (requirement 12.2).
// When enabled, Community or User is required. An empty community
// rejects v1 and v2c traps. User enables v3.
type Traps struct {
	Enabled      *bool  `json:"enabled"`
	Listen       string `json:"listen"`
	Community    string `json:"community,omitempty"`
	User         string `json:"user,omitempty"`
	AuthProtocol string `json:"authProtocol,omitempty"`
	AuthPass     string `json:"authPass,omitempty"`
	PrivProtocol string `json:"privProtocol,omitempty"`
	PrivPass     string `json:"privPass,omitempty"`
	EngineID     string `json:"engineId,omitempty"`
}

// On reports whether the receiver should bind.
func (t Traps) On() bool { return t.Enabled != nil && *t.Enabled }

// Rule matches a stored log or trap and raises an alert (requirement 12.3).
// A set severity is the least-severe syslog level that still matches:
// a higher number is less severe and does not fire. Empty fields are
// wildcards. Message is a RE2 expression. OID is an exact numeric OID.
type Rule struct {
	Name     string `json:"name"`
	Host     string `json:"host,omitempty"`
	Severity *int   `json:"severity,omitempty"`
	Facility *int   `json:"facility,omitempty"`
	OID      string `json:"oid,omitempty"`
	Message  string `json:"message,omitempty"`
}

// Grafana is where d-solo panels are loaded from.
// URL empty, or AllowEmbedding false, means embedding is not configured.
type Grafana struct {
	URL            string `json:"url"`
	OrgID          int    `json:"orgId"`
	DashboardUID   string `json:"dashboardUid"`
	AllowEmbedding bool   `json:"allowEmbedding"`
}

// AuthConfig selects none or local users (requirement 2.5).
// PasswordHash is a bcrypt hash. Plain passwords are rejected.
type AuthConfig struct {
	Mode  string `json:"mode"`
	Users []User `json:"users"`
}

// User is one local account.
type User struct {
	Name         string `json:"name"`
	PasswordHash string `json:"passwordHash"`
}

// KeyStoreConfig is the key-storage section of the config.
type KeyStoreConfig struct {
	// Mode is ModeKeystore or ModeInline.
	Mode string `json:"mode"`
	// InlineAck must be true before inline mode is accepted.
	InlineAck bool `json:"inlineAck"`
	// Keys are addressed by id. PrivateKey is set only in inline mode.
	Keys []KeyRef `json:"keys"`
}

// Ping is the fping burst used for every target.
type Ping struct {
	// Count is the number of probes in one burst.
	Count int `json:"count"`
	// Period is the gap between probes, as a Go duration.
	Period string `json:"period"`
	// Timeout is the per-probe timeout, as a Go duration.
	Timeout string `json:"timeout"`
}

// Target is one monitored unit, identified by its address.
// Name is an optional display name. When it is empty the address is
// the name used by /device URLs, the scheduler, and logs.
// N and M are DownAfter and UpAfter.
// A nil threshold means that metric is not alerted.
// Display is status or graph. A new device is status: a tile only.
// UplinkMetrics lists min, avg, max, and loss. They are drawn on the
// uplink graph only when Display is graph.
// DependsOn names one upstream device by canonical IP. While that
// device is down, this target is not checked. Empty means no parent
// and is omitted from the file. A disabled parent is skipped: the
// child uses the next enabled ancestor, or no parent.
// Ping nil or true means fping runs. False is a unit that is not pinged,
// which is how a DNS or HTTP check with no ping target is stored.
// Disabled stops ping, SNMP, SSH, SMART, and the nested DNS and HTTP
// checks. False is omitted from the file.
// HomeUplink and HomeBandwidth control the homepage graphs for this
// target. Nil or true draws the graph when the target otherwise has
// those series. False hides that graph. Existing files omit both
// fields, which keeps the graphs on.
// Checks are the DNS and HTTP probes collected on this address.
// SSH is agentless collection for this PC. Nil means the target is not
// an SSH monitor. When ping runs, it stays the liveness check for SNMP
// and SSH. HTTP and DNS checks are separate collectors and are not
// gated by that ping.
type Target struct {
	Name          string     `json:"name,omitempty"`
	Address       string     `json:"address"`
	DependsOn     string     `json:"dependsOn,omitempty"`
	Display       string     `json:"display"`
	DownAfter     int        `json:"downAfter"`
	UpAfter       int        `json:"upAfter"`
	Latency       *Threshold `json:"latency,omitempty"`
	Loss          *Threshold `json:"loss,omitempty"`
	Unreachable   *Threshold `json:"unreachable,omitempty"`
	UplinkMetrics []string   `json:"uplinkMetrics"`
	SNMP          *SNMP      `json:"snmp,omitempty"`
	SSH           *SSH       `json:"ssh,omitempty"`
	Ping          *bool      `json:"ping,omitempty"`
	Disabled      bool       `json:"disabled,omitempty"`
	HomeUplink    *bool      `json:"homeUplink,omitempty"`
	HomeBandwidth *bool      `json:"homeBandwidth,omitempty"`
	Checks        []Check    `json:"checks,omitempty"`
}

// ScheduleName is the name used for URLs, the scheduler, and logs.
// A stored name wins. Otherwise it is the configured address, so an
// unnamed target still has a stable id. It is not a DNS lookup.
func (t Target) ScheduleName() string {
	if name := strings.TrimSpace(t.Name); name != "" {
		return name
	}
	return strings.TrimSpace(t.Address)
}

// Pinged reports whether fping runs for this unit.
// A missing flag means yes, which is every v0.2.0 target.
func (t Target) Pinged() bool {
	return t.Ping == nil || *t.Ping
}

// HomeUplinkOn reports whether the homepage draws this target's uplink
// latency graph. A missing flag means on, which is every existing file.
func (t Target) HomeUplinkOn() bool {
	return t.HomeUplink == nil || *t.HomeUplink
}

// HomeBandwidthOn reports whether the homepage draws this target's
// interface bandwidth graph. A missing flag means on.
func (t Target) HomeBandwidthOn() bool {
	return t.HomeBandwidth == nil || *t.HomeBandwidth
}

// HomeGraphs is the homepage graph-group block.
// SelectedGroup is the saved default. Empty means the first group after
// ordering by Order. A visit can choose another group in the URL; this
// file only stores the default.
type HomeGraphs struct {
	SelectedGroup string           `json:"selectedGroup,omitempty"`
	Groups        []HomeGraphGroup `json:"groups"`
}

// HomeGraphGroup is one selectable set of homepage graphs.
// ID is unique in the file. Order is the stored sort key and is not
// required to be unique. Groups are also kept in file order.
type HomeGraphGroup struct {
	ID     string      `json:"id"`
	Title  string      `json:"title"`
	Order  int         `json:"order"`
	Graphs []HomeGraph `json:"graphs"`
}

// HomeGraph is one panel in a homepage group.
type HomeGraph struct {
	Title  string       `json:"title"`
	Series []HomeSeries `json:"series"`
}

// HomeSeries is one line on a homepage graph.
// Target is a configured target's name, address, or canonical IP.
// Interface is set for an interface series and omitted otherwise.
// Check selects one DNS or HTTP check on that target. It is omitted
// when the series is not a check metric, or when the target has
// exactly one matching check.
type HomeSeries struct {
	Target    string `json:"target"`
	Metric    string `json:"metric"`
	Interface string `json:"interface,omitempty"`
	Check     string `json:"check,omitempty"`
}

// SNMP is one agent. Bandwidth thresholds are octets per second.
// A 100 Mbit/s interface is 12500000 octets/s. Discards are not collected.
type SNMP struct {
	Port         int         `json:"port"`
	Version      string      `json:"version"`
	Community    string      `json:"community,omitempty"`
	User         string      `json:"user,omitempty"`
	AuthProtocol string      `json:"authProtocol,omitempty"`
	AuthPass     string      `json:"authPass,omitempty"`
	PrivProtocol string      `json:"privProtocol,omitempty"`
	PrivPass     string      `json:"privPass,omitempty"`
	Timeout      string      `json:"timeout"`
	Retries      int         `json:"retries"`
	Interfaces   []Interface `json:"interfaces"`
}

// SSH is one agentless PC (requirement 5.5).
// HostKey is the pinned SHA256 fingerprint. Empty until preflight pins it.
// WarnAck records that the operator accepted preflight warnings such as a
// root login. From is an optional authorized_keys from= restriction.
type SSH struct {
	User    string `json:"user"`
	Port    int    `json:"port"`
	KeyID   string `json:"keyId"`
	Profile string `json:"profile"`
	HostKey string `json:"hostKey"`
	Timeout string `json:"timeout"`
	From    string `json:"from,omitempty"`
	WarnAck bool   `json:"warnAck"`
	SMART   *SMART `json:"smart,omitempty"`
}

// SMART is disk health over the same SSH login (requirement 5.5.1).
// The period defaults to one hour. Temperature, when set, is Celsius and
// higher is worse.
type SMART struct {
	Enabled     bool       `json:"enabled"`
	Interval    string     `json:"interval"`
	Temperature *Threshold `json:"temperature,omitempty"`
}

// Interface is one SNMP interface.
// Metrics is in and out. A nil Metrics on a graph target means both.
// An empty Metrics list draws neither direction. Index 0 is resolved
// from ifName, then ifDescr. Bandwidth and Errors alert when set.
// Label is an optional display name. Empty, or the same as Name, is
// omitted from the saved file. Name stays the config key, URL path,
// storage series label, and barnacle dump token.
type Interface struct {
	Name      string     `json:"name"`
	Label     string     `json:"label,omitempty"`
	Index     int        `json:"index,omitempty"`
	Metrics   []string   `json:"metrics"`
	Bandwidth *Threshold `json:"bandwidth,omitempty"`
	Errors    *Threshold `json:"errors,omitempty"`
}

// DisplayName is the operator-facing interface name.
// Label wins when it is set; otherwise Name is shown.
func (i Interface) DisplayName() string {
	if label := strings.TrimSpace(i.Label); label != "" {
		return label
	}
	return i.Name
}

// Host is local CPU, load, memory, disk, network, and temperature.
// Proc and Sys are filesystem roots. Disks are statfs paths. SkipNet
// leaves /proc/net/dev unread. Enabled is false until the operator asks.
type Host struct {
	Enabled bool     `json:"enabled"`
	Proc    string   `json:"proc"`
	Sys     string   `json:"sys"`
	Disks   []string `json:"disks"`
	SkipNet bool     `json:"skipNet"`
}

// Check is one DNS or HTTP probe.
// Liveness feeds a failure into up/down. Without it, a failure still
// stores probe_fail and alerts, and the tile stays up.
// Slow is total response time in milliseconds. CertDays is days of
// certificate life remaining, and a smaller number is worse.
// Name is required and is the series check label.
type Check struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Display   string `json:"display"`
	Liveness  bool   `json:"liveness"`
	DownAfter int    `json:"downAfter"`
	UpAfter   int    `json:"upAfter"`
	Timeout   string `json:"timeout"`

	Server   string `json:"server,omitempty"`
	Query    string `json:"query,omitempty"`
	Type     string `json:"type,omitempty"`
	Expected string `json:"expected,omitempty"`

	URL             string     `json:"url,omitempty"`
	Method          string     `json:"method,omitempty"`
	Status          []int      `json:"status,omitempty"`
	FollowRedirects bool       `json:"followRedirects,omitempty"`
	Match           *Match     `json:"match,omitempty"`
	SkipVerify      bool       `json:"skipVerify,omitempty"`
	Slow            *Threshold `json:"slow,omitempty"`
	CertDays        *CertDays  `json:"certDays,omitempty"`
}

// Match is an HTTP body check. Kind is substring or regex.
type Match struct {
	Kind string `json:"kind"`
	Expr string `json:"expr"`
}

// CertDays is a lower-is-worse pair, in days of certificate life remaining.
// Warn is greater than or equal to Critical. A remaining life at or below
// Critical is critical. At or below Warn, and above Critical, is a warning.
type CertDays struct {
	Warn     float64 `json:"warn"`
	Critical float64 `json:"critical"`
}

// Monitor is one bingo-board row: a ping target, a service check, or the host.
// Address is the configured host or IP. Empty for the local host tile.
// DependsOn is the upstream target's canonical IP. Empty means this row
// has no upstream device.
type Monitor struct {
	Name      string
	Display   string
	Kind      string
	Address   string
	DependsOn string
	// Check is the DNS or HTTP check identity. Empty for ping, host,
	// and Starlink monitors.
	Check string
}

// Threshold is a higher-is-worse warn and critical pair.
// Warn is less than or equal to Critical. A value at or above Critical is
// critical. A value at or above Warn and below Critical is a warning.
type Threshold struct {
	Warn     float64 `json:"warn"`
	Critical float64 `json:"critical"`
}

// KeyRef is one SSH key address. The private key bytes live in the keystore
// unless Mode is inline.
//
// Profile, From, and SMART are the authorized_keys settings chosen when the
// key was generated, so the keys page can rebuild that line. A legacy key
// omits them. ProfileOrDefault is then Linux, From is empty, and
// SMARTOrDefault is true, which is the line the keys page used to build
// for every stored key.
type KeyRef struct {
	ID         string `json:"id"`
	PrivateKey string `json:"privateKey,omitempty"`
	Profile    string `json:"profile,omitempty"`
	From       string `json:"from,omitempty"`
	SMART      *bool  `json:"smart,omitempty"`
}

// ProfileOrDefault is the profile for an authorized_keys line.
// An empty profile is a legacy key and means Linux.
func (k KeyRef) ProfileOrDefault() string {
	if k.Profile == "" {
		return ProfileLinux
	}
	return k.Profile
}

// SMARTOrDefault reports whether the authorized_keys line includes SMART.
// A nil flag is a legacy key and means SMART is included.
func (k KeyRef) SMARTOrDefault() bool {
	if k.SMART == nil {
		return true
	}
	return *k.SMART
}

// Envelope is the include-keys object: a versioned argon2id and
// AES-256-GCM wrapper. It appears only on an include-keys export, not in
// the on-disk config.
type Envelope struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	Memory     uint32 `json:"memory"`
	Threads    uint8  `json:"threads"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Bundle is a config plus an optional include-keys envelope.
// A normal download is a Config. An include-keys download is a Bundle.
type Bundle struct {
	Config
	Keys *Envelope `json:"keys,omitempty"`
}

// File is a config loaded from Path.
type File struct {
	Path   string
	Config Config
}

// Default is the blank config written on first boot.
// The clock is 24-hour, matching the worked example in requirement 8.5.
// Key storage is the file keystore. Storage is ephemeral.
func Default() Config {
	return Config{
		Clock: timefmt.Hour24,
		KeyStore: KeyStoreConfig{
			Mode: ModeKeystore,
			Keys: []KeyRef{},
		},
		Notifier: NotifierNull,
		Auth: AuthConfig{
			Mode:  AuthNone,
			Users: []User{},
		},
		Listen:   DefaultListen,
		Interval: DefaultInterval,
		Retention: Retention{
			Metrics: DefaultMetricsRetention,
			Events:  DefaultEventsRetention,
		},
		Ping: Ping{
			Count:   DefaultPingCount,
			Period:  DefaultPingPeriod,
			Timeout: DefaultPingTimeout,
		},
		GraphRenderer: RendererNative,
		Grafana: Grafana{
			OrgID:        DefaultGrafanaOrg,
			DashboardUID: DefaultDashboardUID,
		},
		Host: Host{
			Proc:  DefaultProcPath,
			Sys:   DefaultSysPath,
			Disks: []string{"/"},
		},
		Targets:  []Target{},
		Starlink: []StarlinkDish{},
		Syslog: Syslog{
			Enabled: flag(true),
			UDP:     DefaultSyslogUDP,
			TCP:     DefaultSyslogTCP,
		},
		Traps: Traps{
			Enabled: flag(false),
			Listen:  DefaultTrapListen,
		},
		Rules: []Rule{},
	}
}

func flag(v bool) *bool { return &v }

// PollInterval parses Interval. Call it on a config that has been validated.
func (c Config) PollInterval() (time.Duration, error) {
	d, err := time.ParseDuration(c.Interval)
	if err != nil {
		return 0, fmt.Errorf("config: interval %q", c.Interval)
	}
	return d, nil
}

// RetentionDurations parses the metrics and events retention periods.
// Call it on a config that has been validated.
func (c Config) RetentionDurations() (metrics, events time.Duration, err error) {
	metrics, err = parseRetention("retention.metrics", c.Retention.Metrics)
	if err != nil {
		return 0, 0, err
	}
	events, err = parseRetention("retention.events", c.Retention.Events)
	if err != nil {
		return 0, 0, err
	}
	return metrics, events, nil
}

// Burst parses the fping period and timeout.
func (p Ping) Burst() (count int, period, timeout time.Duration, err error) {
	period, err = time.ParseDuration(p.Period)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("config: ping.period %q", p.Period)
	}
	timeout, err = time.ParseDuration(p.Timeout)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("config: ping.timeout %q", p.Timeout)
	}
	return p.Count, period, timeout, nil
}

// Ephemeral reports whether metric storage has no location.
// Only an empty storagePath means ephemeral.
func (c Config) Ephemeral() bool {
	return c.StoragePath == ""
}

// Checks is every DNS and HTTP check, in target order.
// The returned slice is a copy of the check values. Nested pointers
// inside a check are still shared with the config.
func (c Config) Checks() []Check {
	n := 0
	for _, target := range c.Targets {
		n += len(target.Checks)
	}
	if n == 0 {
		return nil
	}
	out := make([]Check, 0, n)
	for _, target := range c.Targets {
		out = append(out, target.Checks...)
	}
	return out
}

// Monitors is the bingo-board order: ping targets, then service checks,
// then the host when host collection is enabled.
// A unit that is not pinged does not get a ping tile. Its checks still do.
// An unnamed target's tile and /device path use the address.
func (c Config) Monitors() []Monitor {
	out := make([]Monitor, 0, len(c.Targets)+1)
	for _, target := range c.Targets {
		if !target.Pinged() {
			continue
		}
		display := target.Display
		if display == "" {
			display = DisplayStatus
		}
		out = append(out, Monitor{Name: target.ScheduleName(), Display: display, Kind: KindPing, Address: target.Address, DependsOn: target.DependsOn})
	}
	for _, check := range c.Checks() {
		display := check.Display
		if display == "" {
			display = DisplayStatus
		}
		out = append(out, Monitor{Name: check.Name, Display: display, Kind: check.Kind, Address: checkHost(check), Check: check.Name})
	}
	if c.Host.Enabled {
		out = append(out, Monitor{Name: HostName, Display: DisplayStatus, Kind: KindHost})
	}
	for _, dish := range c.Starlink {
		display := dish.Display
		if display == "" {
			display = DisplayStatus
		}
		host := dish.Address
		if h, _, err := net.SplitHostPort(dish.Address); err == nil {
			host = h
		}
		out = append(out, Monitor{Name: dish.Name, Display: display, Kind: KindStarlink, Address: host})
	}
	return out
}

func checkHost(check Check) string {
	switch check.Kind {
	case KindDNS:
		return check.Server
	case KindHTTP:
		u, err := url.Parse(check.URL)
		if err != nil {
			return ""
		}
		return u.Hostname()
	default:
		return ""
	}
}

// HasInlinePrivateKey reports whether the config holds a working inline
// private key. The download path uses this to show the warning.
func (c Config) HasInlinePrivateKey() bool {
	for _, key := range c.KeyStore.Keys {
		if key.PrivateKey != "" {
			return true
		}
	}
	return false
}

// Load reads the config at path.
// A missing file is an error. Load does not create or rewrite the file.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg, err := Unmarshal(data)
	if err != nil {
		return nil, err
	}
	return &File{Path: path, Config: cfg}, nil
}

// Open reads the config at path.
// A missing file is created as the blank default and created is true.
// An existing file is returned as-is; Open does not rewrite it.
func Open(path string) (_ *File, created bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("config: %w", err)
		}
		cfg := Default()
		if err := Save(path, cfg); err != nil {
			return nil, false, err
		}
		return &File{Path: path, Config: cfg}, true, nil
	}
	cfg, err := Unmarshal(data)
	if err != nil {
		return nil, false, err
	}
	return &File{Path: path, Config: cfg}, false, nil
}

// Save writes cfg to path as pretty JSON, creating the parent directory.
func Save(path string, cfg Config) error {
	data, err := Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return writeAtomic(path, data, fileMode)
}

// SaveFile writes the file's config back to its path.
func (f *File) Save() error {
	return Save(f.Path, f.Config)
}

// Marshal encodes cfg as pretty JSON with one trailing newline.
// cfg is left unchanged, including when validation fails.
func Marshal(cfg Config) ([]byte, error) {
	prepared, err := normalize(cfg)
	if err != nil {
		return nil, err
	}
	return marshalPretty(prepared)
}

// MarshalBundle encodes a download that may carry an include-keys envelope.
// b is left unchanged, including when validation fails.
func MarshalBundle(b Bundle) ([]byte, error) {
	prepared, err := normalize(b.Config)
	if err != nil {
		return nil, err
	}
	b.Config = prepared
	if b.Keys != nil {
		env := *b.Keys
		b.Keys = &env
		if err := b.Keys.Validate(); err != nil {
			return nil, err
		}
	}
	return marshalPretty(b)
}

// Unmarshal decodes pretty or compact JSON.
// Unknown fields are rejected. A v0.2.0 top-level checks array is folded
// onto the per-IP targets. The result is normalized the same way Default is.
// Unmarshal does not write the file.
func Unmarshal(data []byte) (Config, error) {
	cfg, err := decodeConfig(data)
	if err != nil {
		return Config{}, err
	}
	cfg.prepare()
	if err := cfg.validateLoad(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// UnmarshalBundle decodes a config document that may include an encrypted
// keys envelope. A legacy checks array is folded the same way as Unmarshal.
func UnmarshalBundle(data []byte) (Bundle, error) {
	b, err := decodeBundle(data)
	if err != nil {
		return Bundle{}, err
	}
	b.prepare()
	if err := b.validateLoad(); err != nil {
		return Bundle{}, err
	}
	if b.Keys != nil {
		if err := b.Keys.Validate(); err != nil {
			return Bundle{}, err
		}
	}
	return b, nil
}

// Validate checks cfg. Empty clock and mode take the defaults in memory
// when the value was loaded through Unmarshal or Marshal. It accepts
// those empties. Validate does not write those defaults back into cfg,
// or into any slice or nested pointer cfg still owns.
func (c Config) Validate() error {
	_, err := normalize(c)
	return err
}

// normalize returns a detached copy of cfg with defaults filled.
// The caller's slices and nested pointers are not modified.
func normalize(cfg Config) (Config, error) {
	cfg = cfg.clone()
	cfg.prepare()
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) clone() Config {
	c.KeyStore.Keys = slices.Clone(c.KeyStore.Keys)
	c.Auth.Users = slices.Clone(c.Auth.Users)
	c.Host.Disks = slices.Clone(c.Host.Disks)
	c.Targets = cloneTargets(c.Targets)
	c.Starlink = slices.Clone(c.Starlink)
	c.Rules = cloneRules(c.Rules)
	c.Syslog.Enabled = clonePtr(c.Syslog.Enabled)
	c.Traps.Enabled = clonePtr(c.Traps.Enabled)
	c.HomeGraphs = cloneHomeGraphs(c.HomeGraphs)
	c.HomeGraphOrder = slices.Clone(c.HomeGraphOrder)
	c.Probe.AllowCIDRs = slices.Clone(c.Probe.AllowCIDRs)
	return c
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneChecks(in []Check) []Check {
	if in == nil {
		return nil
	}
	out := make([]Check, len(in))
	for i, check := range in {
		check.Status = slices.Clone(check.Status)
		check.Match = clonePtr(check.Match)
		check.Slow = clonePtr(check.Slow)
		check.CertDays = clonePtr(check.CertDays)
		out[i] = check
	}
	return out
}

func cloneTargets(in []Target) []Target {
	if in == nil {
		return nil
	}
	out := make([]Target, len(in))
	for i, target := range in {
		target.Latency = clonePtr(target.Latency)
		target.Loss = clonePtr(target.Loss)
		target.Unreachable = clonePtr(target.Unreachable)
		target.UplinkMetrics = slices.Clone(target.UplinkMetrics)
		target.SNMP = cloneSNMP(target.SNMP)
		target.SSH = cloneSSH(target.SSH)
		target.Ping = clonePtr(target.Ping)
		target.HomeUplink = clonePtr(target.HomeUplink)
		target.HomeBandwidth = clonePtr(target.HomeBandwidth)
		target.Checks = cloneChecks(target.Checks)
		out[i] = target
	}
	return out
}

func cloneHomeGraphs(in *HomeGraphs) *HomeGraphs {
	if in == nil {
		return nil
	}
	out := *in
	if in.Groups == nil {
		return &out
	}
	out.Groups = make([]HomeGraphGroup, len(in.Groups))
	for i, group := range in.Groups {
		group.Graphs = cloneHomeGraphsPanels(group.Graphs)
		out.Groups[i] = group
	}
	return &out
}

func cloneHomeGraphsPanels(in []HomeGraph) []HomeGraph {
	if in == nil {
		return nil
	}
	out := make([]HomeGraph, len(in))
	for i, graph := range in {
		graph.Series = slices.Clone(graph.Series)
		out[i] = graph
	}
	return out
}

func cloneSNMP(s *SNMP) *SNMP {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Interfaces = cloneInterfaces(s.Interfaces)
	return &cp
}

func cloneInterfaces(in []Interface) []Interface {
	if in == nil {
		return nil
	}
	out := make([]Interface, len(in))
	for i, iface := range in {
		iface.Metrics = slices.Clone(iface.Metrics)
		iface.Bandwidth = clonePtr(iface.Bandwidth)
		iface.Errors = clonePtr(iface.Errors)
		out[i] = iface
	}
	return out
}

func cloneSSH(s *SSH) *SSH {
	if s == nil {
		return nil
	}
	cp := *s
	cp.SMART = cloneSMART(s.SMART)
	return &cp
}

func cloneSMART(s *SMART) *SMART {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Temperature = clonePtr(s.Temperature)
	return &cp
}

func cloneRules(in []Rule) []Rule {
	if in == nil {
		return nil
	}
	out := make([]Rule, len(in))
	for i, rule := range in {
		rule.Severity = clonePtr(rule.Severity)
		rule.Facility = clonePtr(rule.Facility)
		out[i] = rule
	}
	return out
}

// ValidKeyID reports whether id is safe as a single path component under
// the keys directory.
func ValidKeyID(id string) error {
	if id == "" || id == "." || id == ".." || len(id) > 128 || strings.HasPrefix(id, ".") {
		return fmt.Errorf("config: invalid key id %q", id)
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: invalid key id %q", id)
		}
	}
	return nil
}

// Validate checks the include-keys envelope shape.
// Memory is kibibytes, capped so a downloaded file cannot ask for an
// unbounded argon2 allocation.
func (e Envelope) Validate() error {
	if e.Version != 1 {
		return fmt.Errorf("config: keys version %d", e.Version)
	}
	if e.KDF != "argon2id" {
		return fmt.Errorf("config: keys kdf %q", e.KDF)
	}
	if e.Time == 0 || e.Time > 5 {
		return fmt.Errorf("config: keys time %d", e.Time)
	}
	if e.Memory == 0 || e.Memory > 64*1024 {
		return fmt.Errorf("config: keys memory %d", e.Memory)
	}
	if e.Threads == 0 || e.Threads > 4 {
		return fmt.Errorf("config: keys threads %d", e.Threads)
	}
	if e.Salt == "" || e.Nonce == "" || e.Ciphertext == "" {
		return errors.New("config: keys envelope is incomplete")
	}
	return nil
}

func (c *Config) prepare() {
	if c.Clock == "" {
		c.Clock = timefmt.Hour24
	}
	if c.KeyStore.Mode == "" {
		c.KeyStore.Mode = ModeKeystore
	}
	if c.KeyStore.Keys == nil {
		c.KeyStore.Keys = []KeyRef{}
	}
	if c.Notifier == "" {
		c.Notifier = NotifierNull
	}
	if c.Auth.Mode == "" {
		c.Auth.Mode = AuthNone
	}
	if c.Auth.Users == nil {
		c.Auth.Users = []User{}
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.Interval == "" {
		c.Interval = DefaultInterval
	}
	if c.Retention.Metrics == "" {
		c.Retention.Metrics = DefaultMetricsRetention
	}
	if c.Retention.Events == "" {
		c.Retention.Events = DefaultEventsRetention
	}
	if c.Ping.Count == 0 {
		c.Ping.Count = DefaultPingCount
	}
	if c.Ping.Period == "" {
		c.Ping.Period = DefaultPingPeriod
	}
	if c.Ping.Timeout == "" {
		c.Ping.Timeout = DefaultPingTimeout
	}
	if c.GraphRenderer == "" {
		c.GraphRenderer = RendererNative
	}
	if c.Grafana.OrgID == 0 {
		c.Grafana.OrgID = DefaultGrafanaOrg
	}
	if c.Grafana.DashboardUID == "" {
		c.Grafana.DashboardUID = DefaultDashboardUID
	}
	if c.Targets == nil {
		c.Targets = []Target{}
	}
	c.Host.prepare()
	if c.Starlink == nil {
		c.Starlink = []StarlinkDish{}
	}
	c.Syslog.prepare()
	c.Traps.prepare()
	if c.Rules == nil {
		c.Rules = []Rule{}
	}
	c.prepareHomeGraphs()
	c.prepareHomeGraphOrder()
	for i := range c.Targets {
		t := &c.Targets[i]
		if t.DownAfter == 0 {
			t.DownAfter = DefaultDownAfter
		}
		if t.UpAfter == 0 {
			t.UpAfter = DefaultUpAfter
		}
		if t.DependsOn != "" {
			if ip, ok := canonicalParent(t.DependsOn); ok {
				t.DependsOn = ip
			} else {
				t.DependsOn = strings.TrimSpace(t.DependsOn)
			}
		}
		if t.Display == "" {
			t.Display = DisplayStatus
		}
		if t.Display == DisplayGraph && t.UplinkMetrics == nil && t.SNMP == nil {
			t.UplinkMetrics = []string{UplinkMin, UplinkAvg, UplinkMax, UplinkLoss}
		}
		if t.UplinkMetrics == nil {
			t.UplinkMetrics = []string{}
		}
		if t.SNMP != nil {
			t.SNMP.prepare(t.Display)
		}
		if t.SSH != nil {
			t.SSH.prepare()
		}
		for j := range t.Checks {
			t.Checks[j].prepare()
		}
	}
	for i := range c.Starlink {
		c.Starlink[i].prepare()
	}
}

func (s *SSH) prepare() {
	if s.Port == 0 {
		s.Port = DefaultSSHPort
	}
	if s.Timeout == "" {
		s.Timeout = DefaultSSHTimeout
	}
	if s.SMART != nil && s.SMART.Interval == "" {
		s.SMART.Interval = DefaultSMARTInterval
	}
}

func (s *SNMP) prepare(display string) {
	if s.Port == 0 {
		s.Port = DefaultSNMPPort
	}
	if s.Version == "" {
		s.Version = SNMPV2c
	}
	if s.Timeout == "" {
		s.Timeout = DefaultSNMPTimeout
	}
	if s.Retries == 0 {
		s.Retries = DefaultSNMPRetries
	}
	if s.Interfaces == nil {
		s.Interfaces = []Interface{}
	}
	for i := range s.Interfaces {
		iface := &s.Interfaces[i]
		iface.Label = strings.TrimSpace(iface.Label)
		if iface.Label == iface.Name {
			iface.Label = ""
		}
		if display == DisplayGraph && iface.Metrics == nil {
			iface.Metrics = []string{IfaceIn, IfaceOut}
		}
		if iface.Metrics == nil {
			iface.Metrics = []string{}
		}
	}
}
