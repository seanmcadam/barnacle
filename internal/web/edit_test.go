// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestConfigRoundTripDoesNotAlias(t *testing.T) {
	t.Run("config: the snapshot does not share pointer fields with the live config", func(t *testing.T) {
		srv := newAliasServer(t, richConfig(t))
		warn := srv.cfg.Targets[0].Latency.Warn
		uplink := srv.cfg.Targets[0].UplinkMetrics[0]
		community := srv.cfg.Targets[0].SNMP.Community
		metric := srv.cfg.Targets[0].SNMP.Interfaces[0].Metrics[0]
		bandwidth := srv.cfg.Targets[0].SNMP.Interfaces[0].Bandwidth.Warn
		user := srv.cfg.Targets[0].SSH.User
		temp := srv.cfg.Targets[0].SSH.SMART.Temperature.Critical
		syslog := *srv.cfg.Syslog.Enabled
		severity := *srv.cfg.Rules[0].Severity
		status := srv.cfg.Checks()[0].Status[0]
		expr := srv.cfg.Checks()[0].Match.Expr
		disk := srv.cfg.Host.Disks[0]

		snap := srv.config()
		live := srv.cfg
		if snap.Targets[0].Name != "router" || snap.Targets[0].Latency.Warn != warn {
			t.Fatalf("snapshot = %+v", snap.Targets[0])
		}
		if snap.Targets[0].Latency == live.Targets[0].Latency ||
			snap.Targets[0].Loss == live.Targets[0].Loss ||
			snap.Targets[0].Unreachable == live.Targets[0].Unreachable ||
			snap.Targets[0].SNMP == live.Targets[0].SNMP ||
			snap.Targets[0].SNMP.Interfaces[0].Bandwidth == live.Targets[0].SNMP.Interfaces[0].Bandwidth ||
			snap.Targets[0].SNMP.Interfaces[0].Errors == live.Targets[0].SNMP.Interfaces[0].Errors ||
			snap.Targets[0].SSH == live.Targets[0].SSH ||
			snap.Targets[0].SSH.SMART == live.Targets[0].SSH.SMART ||
			snap.Targets[0].SSH.SMART.Temperature == live.Targets[0].SSH.SMART.Temperature ||
			snap.Syslog.Enabled == live.Syslog.Enabled ||
			snap.Traps.Enabled == live.Traps.Enabled ||
			snap.Rules[0].Severity == live.Rules[0].Severity ||
			snap.Rules[0].Facility == live.Rules[0].Facility ||
			snap.Checks()[0].Match == live.Checks()[0].Match ||
			snap.Checks()[0].Slow == live.Checks()[0].Slow ||
			snap.Checks()[0].CertDays == live.Checks()[0].CertDays ||
			&snap.Host.Disks[0] == &live.Host.Disks[0] ||
			&snap.Checks()[0].Status[0] == &live.Checks()[0].Status[0] ||
			&snap.Targets[0].UplinkMetrics[0] == &live.Targets[0].UplinkMetrics[0] ||
			&snap.Targets[0].SNMP.Interfaces[0].Metrics[0] == &live.Targets[0].SNMP.Interfaces[0].Metrics[0] {
			t.Fatal("snapshot aliases the live config")
		}

		snap.Targets[0].Latency.Warn = 9
		snap.Targets[0].UplinkMetrics[0] = config.UplinkLoss
		snap.Targets[0].SNMP.Community = "other"
		snap.Targets[0].SNMP.Interfaces[0].Metrics[0] = config.IfaceOut
		snap.Targets[0].SNMP.Interfaces[0].Bandwidth.Warn = 1
		snap.Targets[0].SSH.User = "root"
		snap.Targets[0].SSH.SMART.Temperature.Critical = 1
		*snap.Syslog.Enabled = false
		*snap.Rules[0].Severity = 7
		snap.Checks()[0].Status[0] = 500
		snap.Checks()[0].Match.Expr = "nope"
		snap.Host.Disks[0] = "/nope"

		got := srv.cfg
		if got.Targets[0].Latency.Warn != warn ||
			got.Targets[0].UplinkMetrics[0] != uplink ||
			got.Targets[0].SNMP.Community != community ||
			got.Targets[0].SNMP.Interfaces[0].Metrics[0] != metric ||
			got.Targets[0].SNMP.Interfaces[0].Bandwidth.Warn != bandwidth ||
			got.Targets[0].SSH.User != user ||
			got.Targets[0].SSH.SMART.Temperature.Critical != temp ||
			*got.Syslog.Enabled != syslog ||
			*got.Rules[0].Severity != severity ||
			got.Checks()[0].Status[0] != status ||
			got.Checks()[0].Match.Expr != expr ||
			got.Host.Disks[0] != disk {
			t.Fatal("snapshot wrote through to the live config")
		}
	})

	t.Run("config: a rejected edit does not change the live config", func(t *testing.T) {
		srv := newAliasServer(t, richConfig(t))
		warn := srv.cfg.Targets[0].Latency.Warn
		disk := srv.cfg.Host.Disks[0]
		syslog := *srv.cfg.Syslog.Enabled
		bandwidth := srv.cfg.Targets[0].SNMP.Interfaces[0].Bandwidth.Critical
		cert := srv.cfg.Checks()[0].CertDays.Warn
		err := srv.updateConfig(func(cfg *config.Config) error {
			cfg.Targets[0].Latency.Warn = 9
			cfg.Host.Disks[0] = "/nope"
			*cfg.Syslog.Enabled = false
			cfg.Targets[0].SNMP.Interfaces[0].Bandwidth.Critical = 1
			cfg.Checks()[0].CertDays.Warn = 1
			return errors.New("reject")
		})
		if err == nil || err.Error() != "reject" {
			t.Fatal(err)
		}
		got := srv.cfg
		if got.Targets[0].Latency.Warn != warn ||
			got.Host.Disks[0] != disk ||
			*got.Syslog.Enabled != syslog ||
			got.Targets[0].SNMP.Interfaces[0].Bandwidth.Critical != bandwidth ||
			got.Checks()[0].CertDays.Warn != cert {
			t.Fatal("rejected edit wrote through to the live config")
		}
	})
}

func TestCommitPublishesSavedConfig(t *testing.T) {
	t.Run("config: a successful save publishes the prepared config without re-reading the file", func(t *testing.T) {
		f := newFixture(t, time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
		loc, err := timefmt.LoadZone("UTC")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := config.Save(path, f.cfg); err != nil {
			t.Fatal(err)
		}
		var applied config.Config
		srv, err := New(Options{
			Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
			Auth: f.authn, ConfigPath: path,
			Apply: func(_ context.Context, cfg config.Config) (ApplyResult, error) {
				applied = cfg
				return ApplyResult{}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.updateConfig(func(cfg *config.Config) error {
			cfg.Timezone = "UTC"
			cfg.Targets = append(cfg.Targets, config.Target{Name: "gw", Address: "192.0.2.1"})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Unmarshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		live, err := config.Marshal(srv.config())
		if err != nil {
			t.Fatal(err)
		}
		disk, err := config.Marshal(loaded)
		if err != nil {
			t.Fatal(err)
		}
		hook, err := config.Marshal(applied)
		if err != nil {
			t.Fatal(err)
		}
		if string(live) != string(disk) || string(live) != string(hook) {
			t.Fatalf("live, disk, and apply diverged\nlive %s\ndisk %s\napply %s", live, disk, hook)
		}
		if len(srv.config().Targets) != 1 || srv.config().Targets[0].Name != "gw" {
			t.Fatalf("published %+v", srv.config().Targets)
		}
	})
}

func TestCommitRollsBackWhenApplyFails(t *testing.T) {
	f := newFixture(t, time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path,
		Apply: func(_ context.Context, cfg config.Config) (ApplyResult, error) {
			calls++
			if calls == 1 {
				if len(cfg.Targets) != 1 || cfg.Targets[0].Name != "gw" || cfg.Targets[0].DownAfter != config.DefaultDownAfter || cfg.Targets[0].Display != config.DisplayStatus {
					t.Fatalf("apply saw %+v", cfg.Targets)
				}
				return ApplyResult{}, errors.New("apply failed")
			}
			if len(cfg.Targets) != 0 {
				t.Fatalf("rollback saw %+v", cfg.Targets)
			}
			if calls == 2 {
				return ApplyResult{}, errors.New("rollback failed")
			}
			t.Fatalf("apply calls = %d", calls)
			return ApplyResult{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = srv.updateConfig(func(cfg *config.Config) error {
		cfg.Targets = append(cfg.Targets, config.Target{Name: "gw", Address: "192.0.2.1"})
		return nil
	})
	if err == nil || err.Error() != "apply failed" {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("apply calls = %d", calls)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, before) {
		t.Fatal("failed apply wrote the config file")
	}
	if len(srv.cfg.Targets) != 0 {
		t.Fatalf("live config = %+v", srv.cfg.Targets)
	}
}

func TestCommitDoesNotBlockReaders(t *testing.T) {
	cases := []struct {
		name string
		fn   bool
	}{
		{name: "config: password hashing does not block a concurrent read", fn: true},
		{name: "config: a collector reload does not block a concurrent read", fn: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
			loc, err := timefmt.LoadZone("UTC")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := config.Save(path, f.cfg); err != nil {
				t.Fatal(err)
			}
			started := make(chan struct{})
			release := make(chan struct{})
			block := func() {
				close(started)
				<-release
			}
			srv, err := New(Options{
				Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
				Auth: f.authn, ConfigPath: path,
				Apply: func(context.Context, config.Config) (ApplyResult, error) {
					if !tc.fn {
						block()
					}
					return ApplyResult{}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			errCh := make(chan error, 1)
			go func() {
				errCh <- srv.updateConfig(func(cfg *config.Config) error {
					if tc.fn {
						block()
					}
					cfg.Targets = append(cfg.Targets, config.Target{Name: "gw", Address: "192.0.2.1"})
					return nil
				})
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("commit did not reach the slow step")
			}
			read := make(chan int, 1)
			go func() {
				read <- len(srv.config().Targets)
			}()
			var saw int
			select {
			case saw = <-read:
			case <-time.After(2 * time.Second):
				t.Fatal("config read blocked during commit")
			}
			if saw != 0 {
				t.Fatalf("read saw %d targets before publish", saw)
			}
			close(release)
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
			if got := srv.config(); len(got.Targets) != 1 || got.Targets[0].Name != "gw" {
				t.Fatalf("published %+v", got.Targets)
			}
		})
	}
}

func TestConfigSnapshotFailureIs500(t *testing.T) {
	t.Run("config: a snapshot that cannot round-trip returns 500 and does not panic", func(t *testing.T) {
		srv := newAliasServer(t, richConfig(t))
		srv.mu.Lock()
		srv.cfg.Targets[0].Latency = &config.Threshold{Warn: math.NaN(), Critical: 1}
		srv.mu.Unlock()
		res := do(t, srv.Handler(), httptest.NewRequest(http.MethodGet, "/", nil))
		if res.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status %d", res.StatusCode)
		}
		_ = res.Body.Close()
		if _, err := srv.snapshotConfig(); err == nil {
			t.Fatal("snapshot succeeded")
		}
	})
}

func richConfig(t *testing.T) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Host.Disks = []string{"/data", "/var"}
	severity, facility := 3, 1
	cfg.Rules = []config.Rule{{
		Name: "disk", Host: "nas", Severity: &severity, Facility: &facility,
	}}
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	cfg.Targets = []config.Target{{
		Name: "router", Address: "192.0.2.10", Display: config.DisplayGraph,
		UplinkMetrics: []string{config.UplinkMin, config.UplinkAvg},
		Latency:       &config.Threshold{Warn: 50, Critical: 200},
		Loss:          &config.Threshold{Warn: 2, Critical: 10},
		Unreachable:   &config.Threshold{Warn: 1, Critical: 1},
		SNMP: &config.SNMP{
			Community: "public",
			Interfaces: []config.Interface{{
				Name:      "eth0",
				Metrics:   []string{config.IfaceIn, config.IfaceOut},
				Bandwidth: &config.Threshold{Warn: 1000, Critical: 100000},
				Errors:    &config.Threshold{Warn: 1, Critical: 10},
			}},
		},
		SSH: &config.SSH{
			User: "barnacle", KeyID: "pi", Profile: config.ProfileLinux,
			SMART: &config.SMART{
				Enabled:     true,
				Temperature: &config.Threshold{Warn: 45, Critical: 60},
			},
		},
	}}
	cfg.SetCheck(config.Check{
		Name: "web", Kind: config.KindHTTP, Liveness: true,
		URL:      "https://example.com/health",
		Status:   []int{200, 204},
		Match:    &config.Match{Kind: config.MatchSubstring, Expr: "ok"},
		Slow:     &config.Threshold{Warn: 100, Critical: 500},
		CertDays: &config.CertDays{Warn: 30, Critical: 7},
	})
	data, err := config.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

func newAliasServer(t *testing.T, cfg config.Config) *Server {
	t.Helper()
	f := newFixture(t, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store: f.store, Config: cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}
