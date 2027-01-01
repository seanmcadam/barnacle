// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryListReadAndPruneErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	cfg := Default()
	if err := SaveKeeping(path, cfg, now); err != nil {
		t.Fatal(err)
	}

	if err := SaveKeeping(path, Config{Clock: "13"}, now); err == nil {
		t.Fatal("invalid config kept a revision")
	}

	asDir := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(asDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveKeeping(asDir, cfg, now); err == nil {
		t.Fatal("save onto a directory succeeded")
	}

	hist := HistoryDir(path)
	if err := os.WriteFile(hist, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListHistory(path); err == nil {
		t.Fatal("history file listed as a directory")
	}
	if err := os.Remove(hist); err != nil {
		t.Fatal(err)
	}

	cfg.Interval = "45s"
	if err := SaveKeeping(path, cfg, time.Time{}); err != nil {
		t.Fatal(err)
	}
	revs, err := ListHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != 1 || !strings.HasPrefix(revs[0].ID, "19700101T000000") {
		t.Fatalf("zero clock revision %+v", revs)
	}
	if _, err := ReadHistory(path, revs[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hist, revs[0].ID+".json"), []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHistory(path, revs[0].ID); err == nil {
		t.Fatal("malformed revision loaded")
	}

	if err := os.Mkdir(filepath.Join(hist, "skip-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ListHistory(path); err != nil {
		t.Fatal(err)
	}

	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode")
	}

	cfg.Interval = "50s"
	if err := SaveKeeping(path, cfg, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hist, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hist, 0o700) })
	cfg.Interval = "55s"
	if err := SaveKeeping(path, cfg, now.Add(2*time.Second)); err == nil {
		t.Fatal("unwritable history accepted a revision")
	}
	if err := os.Chmod(hist, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg = Default()
	path = filepath.Join(t.TempDir(), "config.json")
	if err := SaveKeeping(path, cfg, now); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= HistoryDepth; i++ {
		cfg.Interval = (time.Duration(i+1) * time.Second).String()
		if err := SaveKeeping(path, cfg, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	hist = HistoryDir(path)
	if err := os.Mkdir(filepath.Join(hist, "notes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hist, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hist, 0o700) })
	cfg.Interval = "45s"
	if err := pruneHistory(hist); err == nil {
		t.Fatal("unreadable history pruned")
	}
	if err := SaveKeeping(path, cfg, now.Add(time.Duration(HistoryDepth+1)*time.Second)); err == nil {
		t.Fatal("save pruned an unreadable history directory")
	}

	restoreDir := t.TempDir()
	restorePath := filepath.Join(restoreDir, "config.json")
	first := Default()
	if err := SaveKeeping(restorePath, first, now); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Interval = "45s"
	if err := SaveKeeping(restorePath, second, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	revs, err = ListHistory(restorePath)
	if err != nil || len(revs) != 1 {
		t.Fatalf("restore revisions %v %v", revs, err)
	}
	if err := os.Chmod(restoreDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(restoreDir, 0o700) })
	if _, err := RestoreHistory(restorePath, revs[0].ID, now.Add(2*time.Second)); err == nil {
		t.Fatal("restore wrote into an unwritable directory")
	}
}

func TestValidateGraphIfaceStarlinkAndCheckRejects(t *testing.T) {
	cfg := Default()
	cfg.Ping.Period = "nope"
	if err := cfg.Validate(); err == nil {
		t.Fatal("bad ping.period accepted")
	}

	cfg = Default()
	cfg.Starlink = []StarlinkDish{{Name: "bad name", Address: "192.168.100.1:9200"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("starlink name with a space accepted")
	}
	dish := StarlinkDish{Name: "dish", Address: "192.168.100.1:9200", Display: DisplayStatus, DownAfter: 101, UpAfter: 1, Timeout: DefaultStarlinkTimeout, StatusInterval: DefaultStarlinkStatusInterval, HistoryInterval: DefaultStarlinkHistoryInterval, MapInterval: DefaultStarlinkMapInterval}
	if err := dish.validate(); err == nil {
		t.Fatal("starlink downAfter 101 accepted")
	}
	cfg.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", HistoryInterval: "500ms"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("starlink historyInterval 500ms accepted")
	}
	cfg.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", MapInterval: "500ms"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("starlink mapInterval 500ms accepted")
	}
	cfg.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", SourceIP: "not-an-ip"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("starlink sourceIp hostname accepted")
	}
	cfg.Starlink = []StarlinkDish{{Name: "dish", Address: "dish.local:9200", SourceIP: "192.0.2.10"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	cfg = Default()
	cfg.Targets = []Target{{
		Name: "gw", Address: "192.0.2.1",
		Checks: []Check{{Name: "lookup", Kind: KindDNS, Server: "192.0.2.53", Query: ".", Type: "A"}},
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("dns query . accepted")
	}
	cfg.Targets[0].Checks[0] = Check{
		Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/",
		CertDays: &CertDays{Warn: -1, Critical: 0},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative certDays accepted")
	}

	cfg = Default()
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "bad id", Title: "Web",
	}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("spaced homeGraphs group id accepted")
	}
	cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "web", Title: "Web", Order: maxHomeOrder + 1,
	}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("homeGraphs order overflow accepted")
	}
	cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "web", Title: "Web",
		Graphs: []HomeGraph{{Title: "rtt", Series: []HomeSeries{{Target: "", Metric: "ping_rtt_avg_ms"}}}},
	}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty series target accepted")
	}
	if _, ok := findSeriesTarget(cfg.Targets, "  "); ok {
		t.Fatal("blank series target matched")
	}
	if got := checkMetricKind("dns_ok"); got != KindDNS {
		t.Fatalf("dns metric %q", got)
	}
	if got := checkMetricKind("probe_fail"); got != "" {
		t.Fatalf("probe metric %q", got)
	}
	if got := matchingChecks(Target{}, "ping_rtt_avg_ms"); got != nil {
		t.Fatalf("ping metric checks %+v", got)
	}
	if err := validateHomeSeriesCheck(nil, HomeSeries{Target: "missing", Metric: "http_ok"}, true); err != nil {
		t.Fatal(err)
	}
	if got := (&HomeGraphCheckError{Target: "gw", Metric: "http_ok", Check: "gone"}).Error(); !strings.Contains(got, `"gone"`) {
		t.Fatalf("named check error %q", got)
	}
	badIface := Default()
	badIface.Targets = []Target{{Name: "switch", Address: "192.0.2.20"}}
	badIface.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "ifaces", Title: "Ifaces",
		Graphs: []HomeGraph{{Title: "in", Series: []HomeSeries{{
			Target: "switch", Metric: "if_in_octets_per_second", Interface: "../eth0",
		}}}},
	}}}
	if err := badIface.Validate(); err == nil {
		t.Fatal("homeGraphs accepted ../eth0")
	}
	relaxed := Default()
	relaxed.Targets = []Target{{
		Name: "gw", Address: "192.0.2.1",
		Checks: []Check{
			{Name: "one", Kind: KindHTTP, URL: "https://192.0.2.1/"},
			{Name: "two", Kind: KindHTTP, URL: "https://192.0.2.1/health"},
		},
	}}
	relaxed.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{
		{
			ID: "web", Title: "Web",
			Graphs: []HomeGraph{{Title: "status", Series: []HomeSeries{{Target: "gw", Metric: "http_ok"}}}},
		},
		{ID: "bad", Title: ""},
	}}
	if err := relaxed.validateLoad(); err == nil {
		t.Fatal("load accepted an ambiguous series with an empty group title")
	}

	cfg = Default()
	cfg.HomeGraphs = &HomeGraphs{}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	mons := Config{Starlink: []StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200"}}}.Monitors()
	if len(mons) != 1 || mons[0].Display != DisplayStatus || mons[0].Address != "192.168.100.1" {
		t.Fatalf("dish monitor %+v", mons)
	}

	if err := validHostname("123"); err == nil {
		t.Fatal("numeric hostname accepted")
	}
	if err := validServer("192.0.2.1:53"); err != nil {
		t.Fatal(err)
	}
	if err := validServer("999.1.1.1:53"); err == nil {
		t.Fatal("server with a bad IP host accepted")
	}
	if err := validServer("has space"); err == nil {
		t.Fatal("spaced server accepted")
	}
	if err := validServer("999.1.1.1"); err == nil {
		t.Fatal("bare bad IP server accepted")
	}

	if _, err := validStarlinkAddress("192.168.100.1:9200"); err != nil {
		t.Fatal(err)
	}

	long := strings.Repeat("a", MaxIfaceName-1) + "/b"
	got := IfaceIdent(long, 1, nil)
	if err := ValidIface(got); err != nil {
		t.Fatalf("clipped slash ident %q: %v", got, err)
	}
	used := map[string]struct{}{"if": {}}
	if got := IfaceIdent("!!!", 0, used); got == "if" || got == "" {
		t.Fatalf("empty collision %q", got)
	}

	raw := []byte(`{"clock":`)
	if _, err := Unmarshal(raw); err == nil {
		t.Fatal("truncated JSON accepted")
	}
	if _, err := Unmarshal([]byte("{}\n{")); err == nil {
		t.Fatal("truncated trailing JSON accepted")
	}
	if _, err := UnmarshalBundle([]byte(`{"clock":"13"}` + "\n")); err == nil {
		t.Fatal("invalid bundle accepted")
	}
	if _, err := UnmarshalBundle([]byte(`{"checks":[{"name":"x","kind":"icmp"}]}` + "\n")); err == nil {
		t.Fatal("legacy check with no address accepted")
	}
	if unitKey(".:80") != "" {
		t.Fatalf("dot host key %q", unitKey(".:80"))
	}
	if canonicalAddress(".:80") != "" {
		t.Fatalf("dot canonical %q", canonicalAddress(".:80"))
	}
	if legacyChecksField([]byte("[]")) {
		t.Fatal("array reported a checks field")
	}

	parent := Default()
	parent.Targets = []Target{
		{Name: "up", Address: "192.0.2.1"},
		{Name: "down", Address: "192.0.2.2", DependsOn: "192.0.2.9"},
	}
	if parents := parent.Parents(); len(parents) != 0 {
		t.Fatalf("missing parent kept %v", parents)
	}
	dup := Default()
	dup.Targets = []Target{
		{Name: "a", Address: "192.0.2.1"},
		{Name: "b", Address: "192.0.2.1"},
		{Name: "c", Address: "192.0.2.2", DependsOn: "192.0.2.1"},
	}
	if err := dup.Validate(); err == nil {
		t.Fatal("dependsOn a duplicate address accepted")
	}
	if got := enabledAncestor("missing", map[string]Target{}, map[string]string{}, nil); got != "missing" {
		t.Fatalf("missing ancestor %q", got)
	}
	disabled := map[string]Target{"edge": {Name: "edge", Address: "192.0.2.3", Disabled: true, DependsOn: "192.0.2.1"}}
	if got := enabledAncestor("edge", disabled, map[string]string{"192.0.2.1": "a"}, map[string]struct{}{"192.0.2.1": {}}); got != "" {
		t.Fatalf("dup ancestor %q", got)
	}
	if got := enabledAncestor("edge", disabled, map[string]string{}, nil); got != "" {
		t.Fatalf("missing next ancestor %q", got)
	}

	traps := Default()
	traps.Traps.User = "bad user"
	if err := traps.Validate(); err == nil {
		t.Fatal("spaced trap user accepted")
	}
	traps = Default()
	traps.Traps.User = "barnacle"
	traps.Traps.AuthProtocol = "SHA512"
	traps.Traps.AuthPass = "password"
	if err := traps.Validate(); err == nil {
		t.Fatal("unknown trap auth accepted")
	}
	traps = Default()
	traps.Traps.User = "barnacle"
	traps.Traps.AuthProtocol = "SHA"
	traps.Traps.AuthPass = "password"
	traps.Traps.PrivProtocol = "AES256"
	traps.Traps.PrivPass = "password"
	if err := traps.Validate(); err == nil {
		t.Fatal("unknown trap priv accepted")
	}
	if err := validRuleOID("."); err == nil {
		t.Fatal("dot oid accepted")
	}
	if err := validRuleOID(strings.Repeat("1", 129)); err == nil {
		t.Fatal("long oid accepted")
	}

	weak := Default()
	weak.Targets = []Target{{
		Name: "switch", Address: "192.0.2.20",
		SNMP: &SNMP{Version: SNMPV3, User: "barnacle", AuthProtocol: "MD5", AuthPass: "password", Interfaces: []Interface{{Name: "eth0"}}},
	}}
	if err := weak.Validate(); err != nil {
		t.Fatal(err)
	}
	if !weak.WeakSNMPAuth() {
		t.Fatal("target MD5 was not weak")
	}

	if _, err := ParseMountInfo([]byte("1 0 0:0 / / rw - ext4 /dev/sda1\n")); err == nil {
		t.Fatal("short separator accepted")
	}
	if _, err := ParseMountInfo([]byte("1 0 0:0 / - rw opt foo bar baz\n")); err == nil {
		t.Fatal("early separator accepted")
	}
	if _, err := unescapeMount(`\09x`); err == nil {
		t.Fatal("non-octal escape accepted")
	}

	namedFile := filepath.Join(t.TempDir(), "named")
	if err := os.WriteFile(namedFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListNamed(namedFile); err == nil {
		t.Fatal("named file listed as a directory")
	}
	if err := SaveNamed(filepath.Join(namedFile, "configs"), "lan", Default()); err == nil {
		t.Fatal("named save through a file succeeded")
	}
	if _, err := LoadNamed(t.TempDir(), "has space"); err == nil {
		t.Fatal("spaced named config loaded")
	}

	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Save(filepath.Join(blocker, "config.json"), Default()); err == nil {
		t.Fatal("save through a file succeeded")
	}
	if _, _, err := Open(filepath.Join(blocker, "missing.json")); err == nil {
		t.Fatal("open through a file created a config")
	}
	if os.Geteuid() != 0 {
		ro := t.TempDir()
		if err := os.Chmod(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
		if _, _, err := Open(filepath.Join(ro, "config.json")); err == nil {
			t.Fatal("open wrote the default into an unwritable directory")
		}
	}
	cfg = Default()
	cfg.Host.Sys = "sys"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative host.sys accepted")
	}
	cfg = Default()
	cfg.Host.Disks = []string{"relative"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative host.disks accepted")
	}

	if _, err := ParseMountInfo([]byte("36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue\n")); err != nil {
		t.Fatal(err)
	}
}
