// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func TestValidateRejectsNamedGaps(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := mustRSAPEM(t)

	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{
			name: "empty targets stay valid",
			mut:  func(c *Config) { c.Targets = nil },
		},
		{
			name: "target with no name or address",
			mut: func(c *Config) {
				c.Targets = []Target{{DownAfter: 1, UpAfter: 1}}
			},
			want: "no name or address",
		},
		{
			name: "duplicate dish names",
			mut: func(c *Config) {
				c.Starlink = []StarlinkDish{
					{Name: "dish", Address: "192.168.100.1:9200"},
					{Name: "dish", Address: "192.168.100.2:9200"},
				}
			},
			want: `duplicate target "dish"`,
		},
		{
			name: "duplicate host name",
			mut: func(c *Config) {
				c.Host.Enabled = true
				c.Targets = []Target{{Name: HostName, Address: "192.0.2.1"}}
			},
			want: `duplicate target "host"`,
		},
		{
			name: "duplicate rule names",
			mut: func(c *Config) {
				c.Rules = []Rule{
					{Name: "disk", Message: "fail"},
					{Name: "disk", Message: "error"},
				}
			},
			want: `duplicate rule "disk"`,
		},
		{
			name: "target with nothing to collect",
			mut: func(c *Config) {
				c.Targets = []Target{{Name: "idle", Address: "192.0.2.8", Ping: flag(false)}}
			},
			want: "nothing to collect",
		},
		{
			name: "storage path outside the allow list",
			mut:  func(c *Config) { c.StoragePath = "/etc/barnacle" },
			want: "storagePath",
		},
		{
			name: "storage path with dot dot",
			mut:  func(c *Config) { c.StoragePath = "/data/../etc" },
			want: "storagePath",
		},
		{
			name: "probe empty cidr",
			mut:  func(c *Config) { c.Probe.AllowCIDRs = []string{"  "} },
			want: "probe.allowCidrs",
		},
		{
			name: "probe cidr that is not a network",
			mut:  func(c *Config) { c.Probe.AllowCIDRs = []string{"not-a-cidr"} },
			want: "probe.allowCidrs",
		},
		{
			name: "inline rsa key is not ed25519",
			mut: func(c *Config) {
				c.KeyStore = KeyStoreConfig{
					Mode: ModeInline, InlineAck: true,
					Keys: []KeyRef{{ID: "edge", PrivateKey: rsaPEM}},
				}
			},
			want: "not ed25519",
		},
		{
			name: "iface label overflow",
			mut: func(c *Config) {
				c.Targets = []Target{{
					Name: "switch", Address: "192.0.2.20",
					SNMP: &SNMP{Community: "public", Interfaces: []Interface{{
						Name: "eth0", Label: strings.Repeat("a", MaxIfaceLabel+1),
					}}},
				}}
			},
			want: "label",
		},
		{
			name: "duplicate user",
			mut: func(c *Config) {
				c.Auth = AuthConfig{Mode: AuthLocal, Users: []User{
					{Name: "ada", PasswordHash: string(hash)},
					{Name: "ada", PasswordHash: string(hash)},
				}}
			},
			want: "duplicate user",
		},
		{
			name: "bad user name",
			mut: func(c *Config) {
				c.Auth = AuthConfig{Mode: AuthNone, Users: []User{{Name: "ada lovelace", PasswordHash: string(hash)}}}
			},
			want: "user",
		},
		{
			name: "empty user name",
			mut: func(c *Config) {
				c.Auth = AuthConfig{Mode: AuthNone, Users: []User{{Name: "", PasswordHash: string(hash)}}}
			},
			want: "user",
		},
		{
			name: "bad password hash",
			mut: func(c *Config) {
				c.Auth = AuthConfig{Mode: AuthLocal, Users: []User{{Name: "ada", PasswordHash: "plaintext"}}}
			},
			want: "passwordHash",
		},
		{
			name: "keystore mode",
			mut:  func(c *Config) { c.KeyStore.Mode = "vault" },
			want: "keyStore.mode",
		},
		{
			name: "timezone too long",
			mut:  func(c *Config) { c.Timezone = strings.Repeat("A", 129) },
			want: "timezone",
		},
		{
			name: "ping timeout parse",
			mut:  func(c *Config) { c.Ping.Timeout = "nope" },
			want: "ping.timeout",
		},
		{
			name: "ping timeout bounds",
			mut:  func(c *Config) { c.Ping.Timeout = "2m" },
			want: "ping.timeout",
		},
		{
			name: "retention zero days",
			mut:  func(c *Config) { c.Retention.Metrics = "0d" },
			want: "retention.metrics",
		},
		{
			name: "retention too many days",
			mut:  func(c *Config) { c.Retention.Events = "4000d" },
			want: "retention.events",
		},
		{
			name: "unknown display",
			mut: func(c *Config) {
				c.Targets = []Target{{Name: "gw", Address: "192.0.2.1", Display: "sparkline"}}
			},
			want: "display",
		},
		{
			name: "unknown uplink metric",
			mut: func(c *Config) {
				c.Targets = []Target{{Name: "gw", Address: "192.0.2.1", UplinkMetrics: []string{"p99"}}}
			},
			want: "uplink metric",
		},
		{
			name: "duplicate uplink metric",
			mut: func(c *Config) {
				c.Targets = []Target{{Name: "gw", Address: "192.0.2.1", UplinkMetrics: []string{UplinkAvg, UplinkAvg}}}
			},
			want: "duplicate uplink",
		},
		{
			name: "nan latency",
			mut: func(c *Config) {
				c.Targets = []Target{{Name: "gw", Address: "192.0.2.1", Latency: &Threshold{Warn: math.NaN(), Critical: 1}}}
			},
			want: "not finite",
		},
		{
			name: "starlink bad display",
			mut: func(c *Config) {
				c.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", Display: "sparkline"}}
			},
			want: "display",
		},
		{
			name: "starlink source family",
			mut: func(c *Config) {
				c.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", SourceIP: "2001:db8::1"}}
			},
			want: "sourceIp",
		},
		{
			name: "starlink bad timeout",
			mut: func(c *Config) {
				c.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", Timeout: "1ms"}}
			},
			want: "timeout",
		},
		{
			name: "duplicate check name",
			mut: func(c *Config) {
				c.Targets = []Target{{
					Name: "gw", Address: "192.0.2.1",
					Checks: []Check{
						{Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/"},
						{Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/health"},
					},
				}}
			},
			want: `duplicate target "site"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mut(&cfg)
			err := cfg.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted invalid config")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestProbeAllowCIDRIPLiteral(t *testing.T) {
	cfg := Default()
	cfg.Probe.AllowCIDRs = []string{"192.0.2.10", "2001:db8::10"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyGraphKeysDropOnSave(t *testing.T) {
	raw := []byte(`{"graphRenderer":"grafana","grafana":{"url":"http://grafana.example:3000"}}` + "\n")
	cfg, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "graphRenderer") || strings.Contains(string(data), `"grafana"`) {
		t.Fatalf("legacy keys survived save\n%s", data)
	}
	bundle, err := UnmarshalBundle([]byte(`{"graphRenderer":"svg","grafana":{"url":"http://grafana.example"}}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := MarshalBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "graphRenderer") || strings.Contains(string(saved), `"grafana"`) {
		t.Fatalf("bundle kept legacy keys\n%s", saved)
	}
}

func TestCheckAndReceiverRejects(t *testing.T) {
	base := func() Config {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1",
			Checks: []Check{
				{Name: "resolver", Kind: KindDNS, Server: "192.0.2.53", Query: "example.com"},
				{Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/"},
			},
		}}
		return cfg
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}

	rejects := []struct {
		name string
		mut  func(*Config)
	}{
		{"dns with http fields", func(c *Config) { c.Targets[0].Checks[0].URL = "https://192.0.2.1/" }},
		{"http with dns fields", func(c *Config) { c.Targets[0].Checks[1].Query = "example.com" }},
		{"unknown check kind", func(c *Config) { c.Targets[0].Checks[0].Kind = "icmp" }},
		{"dns bad type", func(c *Config) { c.Targets[0].Checks[0].Type = "ANY" }},
		{"ptr query not ip", func(c *Config) {
			c.Targets[0].Checks[0].Type = "PTR"
			c.Targets[0].Checks[0].Query = "example.com"
		}},
		{"dns expected newline", func(c *Config) { c.Targets[0].Checks[0].Expected = "a\nb" }},
		{"dns empty name", func(c *Config) { c.Targets[0].Checks[0].Query = "" }},
		{"dns name too long", func(c *Config) { c.Targets[0].Checks[0].Query = strings.Repeat("a", 254) }},
		{"dns empty label", func(c *Config) { c.Targets[0].Checks[0].Query = "example..com" }},
		{"dns bad rune", func(c *Config) { c.Targets[0].Checks[0].Query = "exa mple.com" }},
		{"dns server empty host port", func(c *Config) { c.Targets[0].Checks[0].Server = ":53" }},
		{"http bad method", func(c *Config) { c.Targets[0].Checks[1].Method = "PUT" }},
		{"http empty status", func(c *Config) { c.Targets[0].Checks[1].Status = []int{} }},
		{"http status range", func(c *Config) { c.Targets[0].Checks[1].Status = []int{99} }},
		{"http duplicate status", func(c *Config) { c.Targets[0].Checks[1].Status = []int{200, 200} }},
		{"head with match", func(c *Config) {
			c.Targets[0].Checks[1].Method = "HEAD"
			c.Targets[0].Checks[1].Match = &Match{Kind: MatchSubstring, Expr: "ok"}
		}},
		{"match empty expr", func(c *Config) { c.Targets[0].Checks[1].Match = &Match{Kind: MatchSubstring} }},
		{"match bad regex", func(c *Config) { c.Targets[0].Checks[1].Match = &Match{Kind: MatchRegex, Expr: "["} }},
		{"match unknown kind", func(c *Config) { c.Targets[0].Checks[1].Match = &Match{Kind: "glob", Expr: "ok"} }},
		{"cert days on http", func(c *Config) {
			c.Targets[0].Checks[1].URL = "http://192.0.2.1/"
			c.Targets[0].Checks[1].CertDays = &CertDays{Warn: 14, Critical: 7}
		}},
		{"skip verify on http", func(c *Config) {
			c.Targets[0].Checks[1].URL = "http://192.0.2.1/"
			c.Targets[0].Checks[1].SkipVerify = true
		}},
		{"cert days inverted", func(c *Config) { c.Targets[0].Checks[1].CertDays = &CertDays{Warn: 7, Critical: 14} }},
		{"cert days nan", func(c *Config) { c.Targets[0].Checks[1].CertDays = &CertDays{Warn: math.NaN(), Critical: 1} }},
		{"check display graph", func(c *Config) { c.Targets[0].Checks[1].Display = DisplayGraph }},
		{"check timeout", func(c *Config) { c.Targets[0].Checks[1].Timeout = "1ms" }},
		{"http url userinfo", func(c *Config) { c.Targets[0].Checks[1].URL = "https://user@192.0.2.1/" }},
		{"duplicate disk", func(c *Config) { c.Host.Disks = []string{"/", "/"} }},
		{"bad sys path", func(c *Config) { c.Host.Sys = "/etc" }},
		{"bad disk path", func(c *Config) { c.Host.Disks = []string{"relative"} }},
		{"syslog bad tcp", func(c *Config) { c.Syslog.TCP = "nope" }},
		{"rule matches everything", func(c *Config) { c.Rules = []Rule{{Name: "all"}} }},
		{"rule bad name", func(c *Config) { c.Rules = []Rule{{Name: "has space", Message: "x"}} }},
		{"rule severity", func(c *Config) {
			n := 9
			c.Rules = []Rule{{Name: "sev", Severity: &n}}
		}},
		{"rule facility", func(c *Config) {
			n := 99
			c.Rules = []Rule{{Name: "fac", Facility: &n}}
		}},
		{"rule oid", func(c *Config) { c.Rules = []Rule{{Name: "oid", OID: "1.3.x"}} }},
		{"rule empty oid part", func(c *Config) { c.Rules = []Rule{{Name: "oid", OID: "1..3"}} }},
		{"rule message too long", func(c *Config) { c.Rules = []Rule{{Name: "msg", Message: strings.Repeat("a", 257)}} }},
		{"rule bad regex", func(c *Config) { c.Rules = []Rule{{Name: "msg", Message: "["}} }},
		{"traps v3 without user", func(c *Config) { c.Traps.AuthProtocol = "SHA" }},
		{"traps bad community", func(c *Config) { c.Traps.Community = "has space" }},
		{"traps engine id", func(c *Config) { c.Traps.User = "barnacle"; c.Traps.EngineID = strings.Repeat("a", 65) }},
		{"traps engine rune", func(c *Config) { c.Traps.User = "barnacle"; c.Traps.EngineID = "id with space" }},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mut(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func TestSNMPAndSSHRejects(t *testing.T) {
	snmp := func() Config {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "switch", Address: "192.0.2.20",
			SNMP: &SNMP{Community: "public", Interfaces: []Interface{{Name: "eth0"}}},
		}}
		return cfg
	}
	if err := snmp().Validate(); err != nil {
		t.Fatal(err)
	}
	snmpRejects := []struct {
		name string
		mut  func(*Config)
	}{
		{"port", func(c *Config) { c.Targets[0].SNMP.Port = 70000 }},
		{"version", func(c *Config) { c.Targets[0].SNMP.Version = "1" }},
		{"timeout", func(c *Config) { c.Targets[0].SNMP.Timeout = "1ms" }},
		{"retries", func(c *Config) { c.Targets[0].SNMP.Retries = 9 }},
		{"no interface", func(c *Config) { c.Targets[0].SNMP.Interfaces = nil }},
		{"v2c with v3 fields", func(c *Config) { c.Targets[0].SNMP.User = "barnacle" }},
		{"empty community", func(c *Config) { c.Targets[0].SNMP.Community = "" }},
		{"community control", func(c *Config) { c.Targets[0].SNMP.Community = "pub lic" }},
		{"duplicate iface", func(c *Config) {
			c.Targets[0].SNMP.Interfaces = []Interface{{Name: "eth0"}, {Name: "eth0"}}
		}},
		{"bad index", func(c *Config) { c.Targets[0].SNMP.Interfaces[0].Index = -1 }},
		{"duplicate index", func(c *Config) {
			c.Targets[0].SNMP.Interfaces = []Interface{{Name: "eth0", Index: 1}, {Name: "eth1", Index: 1}}
		}},
		{"unknown iface metric", func(c *Config) { c.Targets[0].SNMP.Interfaces[0].Metrics = []string{"drops"} }},
		{"duplicate iface metric", func(c *Config) { c.Targets[0].SNMP.Interfaces[0].Metrics = []string{IfaceIn, IfaceIn} }},
		{"label control", func(c *Config) { c.Targets[0].SNMP.Interfaces[0].Label = "wan\x01" }},
		{"v3 missing user", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
		}},
		{"auth pass without protocol", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.AuthPass = "password"
		}},
		{"short auth pass", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.AuthProtocol = "SHA"
			c.Targets[0].SNMP.AuthPass = "short"
		}},
		{"unknown auth", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.AuthProtocol = "SHA512"
			c.Targets[0].SNMP.AuthPass = "password"
		}},
		{"priv without auth", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.PrivProtocol = "AES"
			c.Targets[0].SNMP.PrivPass = "password"
		}},
		{"priv pass without protocol", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.PrivPass = "password"
		}},
		{"short priv pass", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.AuthProtocol = "SHA"
			c.Targets[0].SNMP.AuthPass = "password"
			c.Targets[0].SNMP.PrivProtocol = "AES"
			c.Targets[0].SNMP.PrivPass = "short"
		}},
		{"unknown priv", func(c *Config) {
			c.Targets[0].SNMP.Version = SNMPV3
			c.Targets[0].SNMP.Community = ""
			c.Targets[0].SNMP.User = "barnacle"
			c.Targets[0].SNMP.AuthProtocol = "SHA"
			c.Targets[0].SNMP.AuthPass = "password"
			c.Targets[0].SNMP.PrivProtocol = "AES256"
			c.Targets[0].SNMP.PrivPass = "password"
		}},
	}
	for _, tc := range snmpRejects {
		t.Run("snmp "+tc.name, func(t *testing.T) {
			cfg := snmp()
			tc.mut(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("accepted invalid snmp")
			}
		})
	}

	sshCfg := func() Config {
		cfg := Default()
		cfg.KeyStore.Keys = []KeyRef{{ID: "edge"}}
		cfg.Targets = []Target{{
			Name: "pc", Address: "192.0.2.30",
			SSH: &SSH{User: "barnacle", KeyID: "edge", Profile: ProfileLinux},
		}}
		return cfg
	}
	if err := sshCfg().Validate(); err != nil {
		t.Fatal(err)
	}
	sshRejects := []struct {
		name string
		mut  func(*Config)
	}{
		{"port", func(c *Config) { c.Targets[0].SSH.Port = 70000 }},
		{"bad key id", func(c *Config) { c.Targets[0].SSH.KeyID = "../x" }},
		{"missing key", func(c *Config) { c.Targets[0].SSH.KeyID = "other" }},
		{"profile", func(c *Config) { c.Targets[0].SSH.Profile = "bsd" }},
		{"host key", func(c *Config) { c.Targets[0].SSH.HostKey = "md5:abcd" }},
		{"host key alphabet", func(c *Config) {
			c.Targets[0].SSH.HostKey = "SHA256:" + strings.Repeat("!", 43)
		}},
		{"timeout", func(c *Config) { c.Targets[0].SSH.Timeout = "1ms" }},
		{"from too long", func(c *Config) { c.Targets[0].SSH.From = strings.Repeat("a", 257) }},
		{"smart interval", func(c *Config) { c.Targets[0].SSH.SMART = &SMART{Enabled: true, Interval: "1s"} }},
		{"smart temperature", func(c *Config) {
			c.Targets[0].SSH.SMART = &SMART{Enabled: true, Temperature: &Threshold{Warn: 1, Critical: 200}}
		}},
	}
	for _, tc := range sshRejects {
		t.Run("ssh "+tc.name, func(t *testing.T) {
			cfg := sshCfg()
			tc.mut(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("accepted invalid ssh")
			}
		})
	}
}

func TestIfaceClipAndIdent(t *testing.T) {
	long := strings.Repeat("a", MaxIfaceName+8)
	got := IfaceIdent(long, 1, nil)
	if len(got) > MaxIfaceName {
		t.Fatalf("clipped ident %q", got)
	}
	if err := ValidIface(got); err != nil {
		t.Fatal(err)
	}

	if got := IfaceIdent("!!!", 0, nil); got != "iface" {
		t.Fatalf("empty sanitize %q", got)
	}
	if got := IfaceIdent("!!!", 7, nil); got != "if7" {
		t.Fatalf("index fallback %q", got)
	}
	if got := IfaceIdent("/", 3, nil); got != "if3" {
		t.Fatalf("slash sanitize %q", got)
	}
	if got := IfaceIdent("foo//bar", 1, nil); got != "foo/bar" {
		t.Fatalf("slash collapse %q", got)
	}
	if got := IfaceIdent("foo/./bar", 1, nil); !strings.Contains(got, "-") {
		t.Fatalf("dot segment %q", got)
	}

	used := map[string]struct{}{}
	base := strings.Repeat("n", MaxIfaceName)
	first := IfaceIdent(base, 1, used)
	second := IfaceIdent(base, 2, used)
	if first != base {
		t.Fatalf("first %q", first)
	}
	if second == first || len(second) > MaxIfaceName {
		t.Fatalf("collision %q", second)
	}
	if err := ValidIface(second); err != nil {
		t.Fatal(err)
	}

	if clipIface("eth0", 0) != "if" {
		t.Fatal("clipIface max 0")
	}
	if clipIface("///", 8) != "if" {
		t.Fatalf("clipIface empty %q", clipIface("///", 8))
	}
	if clipIface("aa//bb--cc", 20) != "aa/bb-cc" {
		t.Fatalf("clipIface collapse %q", clipIface("aa//bb--cc", 20))
	}

	if IfaceLabel("", "eth0") != "" || IfaceLabel("eth0", "eth0") != "" {
		t.Fatal("matching label should be empty")
	}
	if got := IfaceLabel("wan\x01name", "eth0"); got != "wanname" {
		t.Fatalf("control strip %q", got)
	}
	if got := IfaceLabel("\x01\x02", "eth0"); got != "" {
		t.Fatalf("only controls %q", got)
	}
	longLabel := strings.Repeat("L", MaxIfaceLabel+10)
	clipped := IfaceLabel(longLabel, "eth0")
	if len(clipped) != MaxIfaceLabel {
		t.Fatalf("label clip len %d", len(clipped))
	}
	euro := strings.Repeat("a", MaxIfaceLabel-1) + "€ leftover"
	clipped = IfaceLabel(euro, "eth0")
	if strings.Contains(clipped, "leftover") || len(clipped) > MaxIfaceLabel {
		t.Fatalf("utf8 clip %q", clipped)
	}
	if clipLabel("", 10) != "" || clipLabel("abc", 0) != "" {
		t.Fatal("clipLabel empty")
	}
	if clipLabel("short", 10) != "short" {
		t.Fatal("clipLabel keep")
	}
}

func TestHomeGraphsLoadAndValidate(t *testing.T) {
	cfg := Default()
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	cfg.SetCheck(Check{Name: "one", Kind: KindHTTP, URL: "https://192.0.2.1/"})
	cfg.SetCheck(Check{Name: "two", Kind: KindHTTP, URL: "https://192.0.2.1/health"})
	cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "web", Title: "Web", Order: 1,
		Graphs: []HomeGraph{{
			Title:  "status",
			Series: []HomeSeries{{Target: "gw", Metric: "http_ok"}},
		}},
	}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("ambiguous check accepted")
	} else if _, ok := err.(*HomeGraphAmbiguousError); !ok {
		t.Fatalf("error %T %v", err, err)
	}

	raw, err := Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	_ = raw
	body := `{
  "targets": [
    {"name": "gw", "address": "192.0.2.1", "checks": [
      {"name": "one", "kind": "http", "url": "https://192.0.2.1/"},
      {"name": "two", "kind": "http", "url": "https://192.0.2.1/health"}
    ]}
  ],
  "homeGraphs": {"groups": [{"id": "web", "title": "Web", "order": 1, "graphs": [{"title": "status", "series": [{"target": "gw", "metric": "http_ok"}]}]}]},
  "homeGraphOrder": ["uplink-gw"]
}`
	if _, err := Unmarshal([]byte(body)); err != nil {
		t.Fatalf("load should accept ambiguous series: %v", err)
	}
	badOrder := strings.Replace(body, `"uplink-gw"`, `"nope"`, 1)
	if _, err := Unmarshal([]byte(badOrder)); err == nil {
		t.Fatal("load accepted a bad homeGraphOrder")
	}

	missing := cfg
	missing.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "web", Title: "Web",
		Graphs: []HomeGraph{{Title: "status", Series: []HomeSeries{{Target: "gw", Metric: "http_ok", Check: "gone"}}}},
	}}}
	if err := missing.Validate(); err == nil {
		t.Fatal("missing check accepted")
	} else if e, ok := err.(*HomeGraphCheckError); !ok || e.Check != "gone" {
		t.Fatalf("error %T %v", err, err)
	}
	if got := (&HomeGraphCheckError{Target: "gw", Metric: "http_ok"}).Error(); !strings.Contains(got, "no matching check") {
		t.Fatalf("empty check error %q", got)
	}

	none := Default()
	none.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	none.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "web", Title: "Web",
		Graphs: []HomeGraph{{Title: "status", Series: []HomeSeries{{Target: "gw", Metric: "http_ok"}}}},
	}}}
	if err := none.Validate(); err == nil {
		t.Fatal("http metric with no check accepted")
	}

	probe := Default()
	probe.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	probe.SetCheck(Check{Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/"})
	probe.HomeGraphs = &HomeGraphs{
		SelectedGroup: "web",
		Groups: []HomeGraphGroup{{
			ID: "web", Title: "Web",
			Graphs: []HomeGraph{{Title: "fail", Series: []HomeSeries{
				{Target: "192.0.2.1", Metric: "probe_fail"},
				{Target: "gw", Metric: "ping_rtt_avg_ms", Check: "site"},
			}}},
		}},
	}
	if err := probe.Validate(); err == nil {
		t.Fatal("check on a ping metric accepted")
	}

	emptyMetric := probe
	emptyMetric.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "web", Title: "Web",
		Graphs: []HomeGraph{{Title: "fail", Series: []HomeSeries{{Target: "gw", Metric: ""}}}},
	}}}
	if err := emptyMetric.Validate(); err == nil {
		t.Fatal("empty metric accepted")
	}

	dupGroup := probe
	dupGroup.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{
		{ID: "web", Title: "Web"},
		{ID: "web", Title: "Again"},
	}}
	if err := dupGroup.Validate(); err == nil {
		t.Fatal("duplicate group accepted")
	}

	selected := probe
	selected.HomeGraphs = &HomeGraphs{SelectedGroup: "missing", Groups: []HomeGraphGroup{{ID: "web", Title: "Web"}}}
	if err := selected.Validate(); err == nil {
		t.Fatal("unknown selected group accepted")
	}

	canonical := Default()
	canonical.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	canonical.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "up", Title: "Up",
		Graphs: []HomeGraph{{Title: "rtt", Series: []HomeSeries{{Target: "::ffff:192.0.2.1", Metric: "ping_rtt_avg_ms"}}}},
	}}}
	if err := canonical.Validate(); err != nil {
		t.Fatal(err)
	}

	prepared := Default()
	prepared.HomeGraphs = &HomeGraphs{}
	prepared.prepareHomeGraphs()
	if prepared.HomeGraphs.Groups == nil {
		t.Fatal("nil groups stayed nil")
	}
	prepared.HomeGraphs.Groups = []HomeGraphGroup{{ID: "web", Title: "Web"}}
	prepared.prepareHomeGraphs()
	if prepared.HomeGraphs.Groups[0].Graphs == nil {
		t.Fatal("nil graphs stayed nil")
	}
	prepared.HomeGraphs.Groups[0].Graphs = []HomeGraph{{Title: "rtt"}}
	prepared.prepareHomeGraphs()
	if prepared.HomeGraphs.Groups[0].Graphs[0].Series == nil {
		t.Fatal("nil series stayed nil")
	}
}

func TestHistoryAndNamedRejects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	if err := SaveKeeping(path, Default(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHistory(path, "../x"); err == nil {
		t.Fatal("path revision accepted")
	}
	if _, err := ReadHistory(path, ""); err == nil {
		t.Fatal("empty revision accepted")
	}
	if _, err := ReadHistory(path, "missing"); err == nil {
		t.Fatal("missing revision loaded")
	}
	if _, err := RestoreHistory(path, "missing", now); err == nil {
		t.Fatal("missing revision restored")
	}

	hist := HistoryDir(path)
	if err := os.MkdirAll(hist, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hist, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hist, "bad id.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	revs, err := ListHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, rev := range revs {
		if rev.ID == "bad id" || rev.ID == "notes" {
			t.Fatalf("listed junk revision %+v", rev)
		}
	}

	missingDir := filepath.Join(dir, "no-such", "config.json")
	if _, err := ListHistory(missingDir); err != nil {
		t.Fatal(err)
	}

	if err := ValidConfigName(".hidden"); err == nil {
		t.Fatal("dot name accepted")
	}
	if err := ValidConfigName("has space"); err == nil {
		t.Fatal("space name accepted")
	}
	if _, err := ListNamed(filepath.Join(dir, "missing-named")); err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(dir, "configs")
	if err := os.MkdirAll(named, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(named, "dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(named, "skip.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(named, ".hidden.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveNamed(named, "lan", Default()); err != nil {
		t.Fatal(err)
	}
	names, err := ListNamed(named)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "lan" {
		t.Fatalf("names %v", names)
	}
	if _, err := LoadNamed(named, "missing"); err == nil {
		t.Fatal("missing named config loaded")
	}
	if err := SaveNamed(named, "lan", Config{Clock: "13"}); err == nil {
		t.Fatal("invalid named config saved")
	}

	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveKeeping(filepath.Join(blocker, "config.json"), Default(), now); err == nil {
		t.Fatal("save through a file succeeded")
	}
	if _, _, err := Open(filepath.Join(blocker, "config.json")); err == nil {
		t.Fatal("open through a file succeeded")
	}
	if err := Save(path, Config{Clock: "13"}); err == nil {
		t.Fatal("invalid save succeeded")
	}

	file, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestEnvelopeValidateAndBundle(t *testing.T) {
	ok := Envelope{Version: 1, KDF: "argon2id", Time: 1, Memory: 8, Threads: 1, Salt: "s", Nonce: "n", Ciphertext: "c"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	rejects := []Envelope{
		{Version: 2, KDF: "argon2id", Time: 1, Memory: 8, Threads: 1, Salt: "s", Nonce: "n", Ciphertext: "c"},
		{Version: 1, KDF: "scrypt", Time: 1, Memory: 8, Threads: 1, Salt: "s", Nonce: "n", Ciphertext: "c"},
		{Version: 1, KDF: "argon2id", Time: 0, Memory: 8, Threads: 1, Salt: "s", Nonce: "n", Ciphertext: "c"},
		{Version: 1, KDF: "argon2id", Time: 1, Memory: 0, Threads: 1, Salt: "s", Nonce: "n", Ciphertext: "c"},
		{Version: 1, KDF: "argon2id", Time: 1, Memory: 8, Threads: 0, Salt: "s", Nonce: "n", Ciphertext: "c"},
		{Version: 1, KDF: "argon2id", Time: 1, Memory: 8, Threads: 1, Salt: "", Nonce: "n", Ciphertext: "c"},
	}
	for i, env := range rejects {
		if err := env.Validate(); err == nil {
			t.Fatalf("envelope %d accepted", i)
		}
	}
	if _, err := MarshalBundle(Bundle{Config: Default(), Keys: &Envelope{Version: 2}}); err == nil {
		t.Fatal("bad envelope marshaled")
	}
	if _, err := UnmarshalBundle([]byte(`{"keys":{"version":2}}` + "\n")); err == nil {
		t.Fatal("bad envelope unmarshaled")
	}
	if _, err := UnmarshalBundle([]byte("[]\n")); err == nil {
		t.Fatal("array bundle accepted")
	}
}

func TestRemoveCheckAndRetention(t *testing.T) {
	cfg := Default()
	cfg.SetCheck(Check{Name: "site", Kind: KindHTTP, URL: "https://192.0.2.9/"})
	if len(cfg.Targets) != 1 || len(cfg.Targets[0].Checks) != 1 {
		t.Fatalf("set %+v", cfg.Targets)
	}
	cfg.RemoveCheck("site")
	if len(cfg.Targets) != 0 {
		t.Fatalf("idle target stayed %+v", cfg.Targets)
	}

	cfg = Default()
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	cfg.SetCheck(Check{Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/"})
	cfg.RemoveCheck("other")
	if len(cfg.Targets[0].Checks) != 1 {
		t.Fatalf("unrelated remove %+v", cfg.Targets[0].Checks)
	}
	cfg.RemoveCheck("site")
	if len(cfg.Targets) != 1 || len(cfg.Targets[0].Checks) != 0 {
		t.Fatalf("ping target dropped %+v", cfg.Targets)
	}

	cfg = Default()
	cfg.Retention.Metrics = "nope"
	if _, _, err := cfg.RetentionDurations(); err == nil {
		t.Fatal("bad metrics retention parsed")
	}
	cfg = Default()
	cfg.Retention.Events = "nope"
	if _, _, err := cfg.RetentionDurations(); err == nil {
		t.Fatal("bad events retention parsed")
	}

	if checkHost(Check{Kind: KindHTTP, URL: "://bad"}) != "" {
		t.Fatal("bad url produced a host")
	}
	if checkHost(Check{Kind: "icmp"}) != "" {
		t.Fatal("unknown kind produced a host")
	}

	cfg = Default()
	cfg.Traps.Enabled = flag(true)
	cfg.Traps.Community = "public"
	cfg.Traps.AuthProtocol = "MD5"
	if !cfg.WeakSNMPAuth() {
		t.Fatal("trap MD5 was not weak")
	}

	if unitKey("") != "" || unitKey("   ") != "" {
		t.Fatal("empty unit key")
	}
	if !strings.HasPrefix(unitKey("192.0.2.1:80"), "ip:") {
		t.Fatalf("host port key %q", unitKey("192.0.2.1:80"))
	}
}

func TestValidateLoadKeepsHomeGraphErrors(t *testing.T) {
	cfg := Default()
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1", Display: "sparkline"}}
	if err := cfg.validateLoad(); err == nil {
		t.Fatal("load accepted a bad display")
	}
}

func TestInlinePrivateKeyParseErrors(t *testing.T) {
	cfg := Default()
	cfg.KeyStore = KeyStoreConfig{
		Mode: ModeInline, InlineAck: true,
		Keys: []KeyRef{{ID: "edge", PrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nbm90LWEta2V5\n-----END OPENSSH PRIVATE KEY-----\n"}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("corrupt PEM accepted")
	}
}

func TestDependsOnParentsLeftovers(t *testing.T) {
	cfg := Default()
	cfg.Targets = []Target{
		{Name: "core", Address: "192.0.2.1", Disabled: true, DependsOn: "192.0.2.2"},
		{Name: "mid", Address: "192.0.2.2", Disabled: true, DependsOn: "192.0.2.3"},
		{Name: "edge", Address: "192.0.2.3"},
		{Name: "leaf", Address: "192.0.2.4", DependsOn: "192.0.2.1"},
		{Name: "named", Address: "router.local", DependsOn: "192.0.2.3"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	parents := cfg.Parents()
	if parents["leaf"] != "edge" {
		t.Fatalf("disabled chain parent %v", parents)
	}

	dup := cfg
	dup.Targets = []Target{
		{Name: "a", Address: "192.0.2.1"},
		{Name: "b", Address: "192.0.2.1"},
		{Name: "c", Address: "192.0.2.2", DependsOn: "192.0.2.1"},
	}
	if parents := dup.Parents(); len(parents) != 0 {
		t.Fatalf("duplicate parent kept %v", parents)
	}

	cycle := Default()
	cycle.Targets = []Target{
		{Name: "a", Address: "192.0.2.1", Disabled: true, DependsOn: "192.0.2.2"},
		{Name: "b", Address: "192.0.2.2", Disabled: true, DependsOn: "192.0.2.1"},
		{Name: "c", Address: "192.0.2.3", DependsOn: "192.0.2.1"},
	}
	if parents := cycle.Parents(); parents["c"] != "" {
		t.Fatalf("cycle parent %v", parents)
	}
}

func TestHostHelpersAndMountinfo(t *testing.T) {
	if err := validHostname("."); err == nil {
		t.Fatal("dot hostname accepted")
	}
	if err := validHostPort("127.0.0.1:http", true); err == nil {
		t.Fatal("named port accepted")
	}
	if err := validServer(""); err == nil {
		t.Fatal("empty server accepted")
	}
	if err := validServer("has space"); err == nil {
		t.Fatal("spaced server accepted")
	}
	if err := validServer(":53"); err == nil {
		t.Fatal("empty host server accepted")
	}
	if err := validServer("192.0.2.1:99999"); err == nil {
		t.Fatal("bad server port accepted")
	}
	if err := validURLHost(nil); err == nil {
		t.Fatal("nil url accepted")
	}
	if err := validFromToken(""); err == nil {
		t.Fatal("empty from token accepted")
	}
	if ipShaped("") {
		t.Fatal("empty host is ip shaped")
	}
	if allDigits("") {
		t.Fatal("empty digits")
	}
	if _, err := ParseMountInfo([]byte("short\n")); err == nil {
		t.Fatal("short mount line accepted")
	}
	if _, err := unescapeMount(`\12`); err == nil {
		t.Fatal("short escape accepted")
	}
	if _, err := (ProcMountInfo{Path: filepath.Join(t.TempDir(), "missing")}).ReadMountInfo(); err == nil {
		t.Fatal("missing mountinfo read")
	}
	if _, err := Persistent(staticMount{data: []byte("bad\n")}, "/"); err == nil {
		t.Fatal("bad mountinfo accepted")
	}
}

func TestWeakSNMPAndTokenHelpers(t *testing.T) {
	if err := validToken("id", "", 8); err == nil {
		t.Fatal("empty token accepted")
	}
	if err := validToken("id", "has space", 32); err == nil {
		t.Fatal("spaced token accepted")
	}
	if err := validUserName(strings.Repeat("a", 129)); err == nil {
		t.Fatal("long user accepted")
	}
}

func mustRSAPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}
