// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/seanmcadam/barnacle/internal/fsutil"
	"github.com/seanmcadam/barnacle/internal/testutil"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestLoad(t *testing.T) {
	t.Run("missing file is an error and is not created", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.json")
		if _, err := Load(path); err == nil {
			t.Fatal("Load of a missing file succeeded")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("Load created a missing file")
		}
	})
	t.Run("existing file is returned and not rewritten", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		raw := []byte("{\"storagePath\":\"/data\",\"targets\":[{\"name\":\"gateway\",\"address\":\"192.0.2.1\"}]}\n")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		file, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if file.Config.StoragePath != "/data" || len(file.Config.Targets) != 1 || file.Config.Targets[0].Name != "gateway" {
			t.Fatalf("loaded = %+v", file.Config)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("Load rewrote the file:\n%s", got)
		}
	})
}

func TestOpen(t *testing.T) {
	t.Run("missing file writes the blank default; a second open keeps it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		file, created, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if !created {
			t.Fatal("created = false")
		}
		if !file.Config.Ephemeral() {
			t.Fatal("blank config should be ephemeral")
		}
		if file.Config.Clock != timefmt.Hour24 || file.Config.KeyStore.Mode != ModeKeystore {
			t.Fatalf("default = %+v", file.Config)
		}
		first, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := Marshal(Default())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, want) {
			t.Fatalf("blank default =\n%s\nwant\n%s", first, want)
		}

		again, created, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if created {
			t.Fatal("second open created a file")
		}
		second, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Fatal("second open rewrote the blank default")
		}
		if again.Config.Clock != timefmt.Hour24 {
			t.Fatalf("second config = %+v", again.Config)
		}

		const replacement = "{\"storagePath\":\"/data\",\"timezone\":\"UTC\",\"clock\":\"12\",\"keyStore\":{\"mode\":\"keystore\",\"inlineAck\":false,\"keys\":[{\"id\":\"edge\"}]}}\n"
		if err := os.WriteFile(path, []byte(replacement), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded, created, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if created {
			t.Fatal("open of an existing file reported created")
		}
		kept, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(kept) != replacement {
			t.Fatalf("open rewrote an existing file:\n%s", kept)
		}
		if loaded.Config.StoragePath != "/data" || loaded.Config.Timezone != "UTC" || loaded.Config.Clock != timefmt.Hour12 {
			t.Fatalf("loaded = %+v", loaded.Config)
		}
		if loaded.Config.Ephemeral() {
			t.Fatal("storagePath /data should not be ephemeral")
		}
		if len(loaded.Config.KeyStore.Keys) != 1 || loaded.Config.KeyStore.Keys[0].ID != "edge" {
			t.Fatalf("keys = %+v", loaded.Config.KeyStore.Keys)
		}
	})
}

func TestSaveLoadSave(t *testing.T) {
	t.Run("save, load, save is byte-for-byte the same pretty JSON", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nested", "config.json")
		cfg := Default()
		cfg.StoragePath = "/var/lib/barnacle"
		cfg.Timezone = "UTC"
		cfg.Clock = timefmt.Hour12
		cfg.KeyStore.Keys = []KeyRef{{ID: "edge"}}
		if err := Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		first, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := Unmarshal(first)
		if err != nil {
			t.Fatal(err)
		}
		if err := Save(path, loaded); err != nil {
			t.Fatal(err)
		}
		second, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Fatalf("resave changed bytes\nfirst:\n%s\nsecond:\n%s", first, second)
		}
	})
}

func TestPretty(t *testing.T) {
	t.Run("two-space indent and a single trailing newline", func(t *testing.T) {
		cfg := Default()
		cfg.KeyStore.Keys = []KeyRef{{ID: "edge"}}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)

		path := filepath.Join(t.TempDir(), "config.json")
		if err := Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		onDisk, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(onDisk, data) {
			t.Fatal("Save bytes differ from Marshal")
		}
	})
}

func TestFieldOrder(t *testing.T) {
	t.Run("struct field order matches the golden file", func(t *testing.T) {
		data, err := Marshal(Default())
		if err != nil {
			t.Fatal(err)
		}
		testutil.Golden(t, filepath.Join("testdata", "default.golden"), data)
	})
}

func TestUnknownField(t *testing.T) {
	t.Run("unknown JSON field fails validation", func(t *testing.T) {
		_, err := Unmarshal([]byte("{\n  \"storagePath\": \"\",\n  \"nope\": true\n}\n"))
		if err == nil {
			t.Fatal("unknown field was accepted")
		}
		if !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("error = %v", err)
		}
		_, err = Unmarshal([]byte("{\"keyStore\":{\"mode\":\"keystore\",\"extra\":1}}\n"))
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("nested unknown field error = %v", err)
		}
	})
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "null", body: "null\n"},
		{name: "array", body: "[]\n"},
		{name: "empty", body: ""},
		{name: "trailing", body: "{}\n{}"},
		{name: "bad clock", body: "{\"clock\":\"13\"}\n"},
		{name: "bad zone", body: "{\"timezone\":\"Not/AZone\"}\n"},
		{name: "inline without ack", body: "{\"keyStore\":{\"mode\":\"inline\",\"inlineAck\":false,\"keys\":[]}}\n"},
		{name: "private key in keystore mode", body: "{\"keyStore\":{\"mode\":\"keystore\",\"keys\":[{\"id\":\"a\",\"privateKey\":\"secret\"}]}}\n"},
		{name: "bad id", body: "{\"keyStore\":{\"keys\":[{\"id\":\"../x\"}]}}\n"},
		{name: "duplicate id", body: "{\"keyStore\":{\"keys\":[{\"id\":\"a\"},{\"id\":\"a\"}]}}\n"},
		{name: "bad key profile", body: "{\"keyStore\":{\"keys\":[{\"id\":\"a\",\"profile\":\"bsd\"}]}}\n"},
		{name: "bad key from", body: "{\"keyStore\":{\"keys\":[{\"id\":\"a\",\"from\":\"has space\"}]}}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Unmarshal([]byte(tc.body)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestKeyRefLineSettings(t *testing.T) {
	cfg := Default()
	cfg.KeyStore.Keys = []KeyRef{
		{ID: "old"},
		{ID: "mac", Profile: ProfileMacOS, From: "192.0.2.10", SMART: flag(false)},
		{ID: "win", Profile: ProfileWindows, SMART: flag(true)},
	}
	data, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertPretty(t, data)
	if !bytes.Contains(data, []byte("\"profile\": \"macos\"")) || !bytes.Contains(data, []byte("\"from\": \"192.0.2.10\"")) || !bytes.Contains(data, []byte("\"smart\": false")) || !bytes.Contains(data, []byte("\"smart\": true")) {
		t.Fatalf("settings were not pretty-printed\n%s", data)
	}
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	old, err := json.Marshal(loaded.KeyStore.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(old) != `{"id":"old"}` {
		t.Fatalf("legacy key json %s", old)
	}
	if loaded.KeyStore.Keys[0].ProfileOrDefault() != ProfileLinux || !loaded.KeyStore.Keys[0].SMARTOrDefault() || loaded.KeyStore.Keys[0].From != "" {
		t.Fatalf("legacy defaults %+v", loaded.KeyStore.Keys[0])
	}
	mac := loaded.KeyStore.Keys[1]
	if mac.ProfileOrDefault() != ProfileMacOS || mac.From != "192.0.2.10" || mac.SMARTOrDefault() || mac.SMART == nil {
		t.Fatalf("mac %+v", mac)
	}
	win := loaded.KeyStore.Keys[2]
	if win.ProfileOrDefault() != ProfileWindows || win.From != "" || !win.SMARTOrDefault() || win.SMART == nil || !*win.SMART {
		t.Fatalf("win %+v", win)
	}
	again, err := Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Fatalf("resave changed bytes\n%s", again)
	}
}

func TestInvalidFileIsLeftInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(path); err == nil {
		t.Fatal("expected an error")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{" {
		t.Fatalf("file = %q", got)
	}
}

func TestEmptyObjectNormalizes(t *testing.T) {
	cfg, err := Unmarshal([]byte("{}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Ephemeral() || cfg.Clock != timefmt.Hour24 || cfg.KeyStore.Mode != ModeKeystore {
		t.Fatalf("normalized = %+v", cfg)
	}
	data, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("marshal =\n%s", data)
	}
}

func TestSaveErrExplainsBusyMount(t *testing.T) {
	err := saveErr("/config/config.json", syscall.EBUSY)
	if !errors.Is(err, syscall.EBUSY) {
		t.Fatal(err)
	}
	if !strings.Contains(err.Error(), "mount the config directory") || !strings.Contains(err.Error(), "not the config file alone") {
		t.Fatal(err)
	}
	ro := saveErr("/config/config.json", syscall.EROFS)
	if !errors.Is(ro, syscall.EROFS) || !strings.Contains(ro.Error(), "writable") {
		t.Fatal(ro)
	}
	other := saveErr("/config/config.json", errors.New("disk full"))
	if strings.Contains(other.Error(), "mount the config directory") {
		t.Fatal(other)
	}
}

func TestDefaultPaths(t *testing.T) {
	if DefaultPath != "/config/config.json" {
		t.Fatal(DefaultPath)
	}
	if DefaultKeysPath != "/config/keys" {
		t.Fatal(DefaultKeysPath)
	}
}

func TestBundleWithoutEnvelopeMatchesConfig(t *testing.T) {
	cfg := Default()
	plain, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := MarshalBundle(Bundle{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, bundle) {
		t.Fatalf("bundle without keys differs\n%s\n%s", plain, bundle)
	}
	if _, err := Unmarshal(plain); err != nil {
		t.Fatal(err)
	}
}

func TestSSHIntegrationConfig(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "integration", "ssh-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Targets) != 1 || cfg.Targets[0].SSH == nil || cfg.Targets[0].SSH.Profile != ProfileLinux {
		t.Fatalf("%+v", cfg.Targets)
	}
	if !cfg.Targets[0].SSH.SMART.Enabled || cfg.Targets[0].SSH.KeyID != "ci" || cfg.Targets[0].SSH.HostKey != "" {
		t.Fatalf("%+v", cfg.Targets[0].SSH)
	}
}

func TestIntegrationConfig(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "integration", "config", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifier != NotifierNull || cfg.Auth.Mode != AuthNone || cfg.Listen != DefaultListen || cfg.Interval != "1s" || len(cfg.Targets) != 5 {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.GraphRenderer != RendererNative {
		t.Fatalf("renderer = %q", cfg.GraphRenderer)
	}
	if cfg.Targets[0].Name != "up" || cfg.Targets[0].Address != "answer" || cfg.Targets[0].DownAfter != 5 {
		t.Fatalf("up = %+v", cfg.Targets[0])
	}
	if cfg.Targets[1].Name != "blackhole" || cfg.Targets[1].Address != "192.0.2.1" || cfg.Targets[1].DownAfter != 2 || cfg.Targets[1].SNMP == nil || cfg.Targets[1].SNMP.Timeout != "5s" {
		t.Fatalf("blackhole = %+v", cfg.Targets[1])
	}
	if cfg.Targets[2].Name != "switch" || cfg.Targets[2].Display != DisplayStatus || cfg.Targets[2].SNMP == nil || cfg.Targets[2].SNMP.Interfaces[0].Name != "lo" {
		t.Fatalf("switch = %+v", cfg.Targets[2])
	}
	if cfg.StoragePath != "/data" || cfg.Ping.Count != 1 || cfg.Ping.Timeout != "200ms" {
		t.Fatalf("ping = %+v storage %s", cfg.Ping, cfg.StoragePath)
	}
	if !cfg.Host.Enabled || cfg.Host.Proc != "/proc" || len(cfg.Checks()) != 4 {
		t.Fatalf("host = %+v checks = %+v", cfg.Host, cfg.Checks())
	}
	if cfg.Checks()[0].Kind != KindDNS || cfg.Checks()[0].Server != "127.0.0.11" || cfg.Checks()[0].Query != "web" || cfg.Checks()[2].Kind != KindHTTP || !cfg.Checks()[2].Liveness {
		t.Fatalf("checks = %+v", cfg.Checks())
	}
	if cfg.Targets[3].Pinged() || cfg.Targets[4].Pinged() {
		t.Fatalf("standalone checks were pinged: %+v %+v", cfg.Targets[3].Ping, cfg.Targets[4].Ping)
	}
}

func TestTargets(t *testing.T) {
	cfg := Default()
	cfg.Targets = []Target{{
		Name:        "router",
		Address:     "192.0.2.10",
		Latency:     &Threshold{Warn: 50, Critical: 200},
		Loss:        &Threshold{Warn: 20, Critical: 50},
		Unreachable: &Threshold{Warn: 1, Critical: 1},
	}, {
		Name:      "blackhole",
		Address:   "2001:db8::1",
		DownAfter: 2,
		UpAfter:   2,
	}}
	data, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertPretty(t, data)
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Fatalf("resave changed bytes\n%s\n%s", data, again)
	}
	if loaded.Notifier != NotifierNull || loaded.Targets[0].DownAfter != DefaultDownAfter {
		t.Fatalf("loaded = %+v", loaded)
	}
	if loaded.Targets[0].Latency == nil || loaded.Targets[0].Latency.Critical != 200 {
		t.Fatalf("latency = %+v", loaded.Targets[0].Latency)
	}
	if loaded.Targets[1].Unreachable != nil {
		t.Fatal("omitted threshold came back")
	}

	omitted, err := Unmarshal([]byte("{}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if omitted.Notifier != NotifierNull || omitted.Interval != DefaultInterval || omitted.Ping.Count != DefaultPingCount {
		t.Fatalf("defaults = %+v", omitted)
	}
	if omitted.Retention.Metrics != DefaultMetricsRetention || omitted.Retention.Events != DefaultEventsRetention {
		t.Fatalf("retention defaults = %+v", omitted.Retention)
	}
}

func TestRetention(t *testing.T) {
	t.Run("omitted retention defaults to 90d metrics and 30d events", func(t *testing.T) {
		cfg, err := Unmarshal([]byte("{}\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Retention.Metrics != "90d" || cfg.Retention.Events != "30d" {
			t.Fatalf("retention = %+v", cfg.Retention)
		}
		metrics, events, err := cfg.RetentionDurations()
		if err != nil {
			t.Fatal(err)
		}
		if metrics != 90*24*time.Hour || events != 30*24*time.Hour {
			t.Fatalf("durations %s %s", metrics, events)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(`"metrics": "90d"`)) || !bytes.Contains(data, []byte(`"events": "30d"`)) {
			t.Fatalf("pretty JSON missing retention defaults:\n%s", data)
		}
	})
	t.Run("JSON overrides replace the default retention", func(t *testing.T) {
		cfg, err := Unmarshal([]byte("{\n  \"retention\": {\n    \"metrics\": \"14d\",\n    \"events\": \"48h\"\n  }\n}\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Retention.Metrics != "14d" || cfg.Retention.Events != "48h" {
			t.Fatalf("retention = %+v", cfg.Retention)
		}
		metrics, events, err := cfg.RetentionDurations()
		if err != nil {
			t.Fatal(err)
		}
		if metrics != 14*24*time.Hour || events != 48*time.Hour {
			t.Fatalf("durations %s %s", metrics, events)
		}
	})
	t.Run("invalid retention is rejected", func(t *testing.T) {
		for _, body := range []string{
			`{"retention":{"metrics":"nope","events":"30d"}}`,
			`{"retention":{"metrics":"90d","events":"0s"}}`,
			`{"retention":{"metrics":"30m","events":"30d"}}`,
			`{"interval":"1ms"}`,
			`{"interval":"100ms"}`,
			`{"interval":"500ms"}`,
		} {
			if _, err := Unmarshal([]byte(body + "\n")); err == nil {
				t.Fatalf("accepted %s", body)
			}
		}
		if _, err := Unmarshal([]byte("{\"interval\":\"1s\"}\n")); err != nil {
			t.Fatal(err)
		}
	})
}

func TestTargetRejects(t *testing.T) {
	cases := []string{
		`{"notifier":"email"}`,
		`{"interval":"nope"}`,
		`{"interval":"0s"}`,
		`{"interval":"1ms"}`,
		`{"interval":"100ms"}`,
		`{"ping":{"count":101,"period":"200ms","timeout":"500ms"}}`,
		`{"ping":{"count":-1,"period":"200ms","timeout":"500ms"}}`,
		`{"targets":[{"name":"a","address":"192.0.2.1","downAfter":1,"upAfter":1},{"name":"a","address":"192.0.2.2","downAfter":1,"upAfter":1}]}`,
		`{"targets":[{"name":"","address":""}]}`,
		`{"targets":[{"name":"a","address":"-bad"}]}`,
		`{"targets":[{"name":"a","address":"192.0.2.1","latency":{"warn":10,"critical":1}}]}`,
	}
	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			if _, err := Unmarshal([]byte(body + "\n")); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestAuthAndListen(t *testing.T) {
	blank, err := Unmarshal([]byte("{}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if blank.Auth.Mode != AuthNone || len(blank.Auth.Users) != 0 || blank.Listen != DefaultListen {
		t.Fatalf("defaults %+v", blank.Auth)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.Auth = AuthConfig{Mode: AuthLocal, Users: []User{{Name: "ada", PasswordHash: string(hash)}}}
	cfg.Listen = "127.0.0.1:8080"
	data, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertPretty(t, data)
	loaded, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Fatalf("resave changed bytes\n%s\n%s", data, again)
	}
	if loaded.Auth.Users[0].PasswordHash != string(hash) {
		t.Fatal("hash changed")
	}

	high := string(hash)
	high = high[:4] + "15" + high[6:]
	cases := []string{
		`{"auth":{"mode":"oidc","users":[]}}`,
		`{"auth":{"mode":"local","users":[]}}`,
		`{"auth":{"mode":"none","users":[{"name":"ada","passwordHash":"plaintext"}]}}`,
		`{"auth":{"mode":"local","users":[{"name":"ada","passwordHash":"` + high + `"},{"name":"ada","passwordHash":"` + high + `"}]}}`,
		`{"listen":"8080"}`,
		`{"listen":"http://127.0.0.1:8080"}`,
	}
	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			if _, err := Unmarshal([]byte(body + "\n")); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestGraphConfig(t *testing.T) {
	t.Run("renderer: a missing graphRenderer field loads as native", func(t *testing.T) {
		cfg, err := Unmarshal([]byte("{}\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.GraphRenderer != RendererNative {
			t.Fatalf("renderer = %q", cfg.GraphRenderer)
		}
		if cfg.Grafana.OrgID != DefaultGrafanaOrg || cfg.Grafana.DashboardUID != DefaultDashboardUID || cfg.Grafana.AllowEmbedding {
			t.Fatalf("grafana = %+v", cfg.Grafana)
		}
	})

	t.Run("renderer: graphRenderer native and grafana round-trip through pretty JSON", func(t *testing.T) {
		for _, renderer := range []string{RendererNative, RendererGrafana} {
			cfg := Default()
			cfg.GraphRenderer = renderer
			cfg.Grafana.URL = "http://grafana.example:3000"
			cfg.Grafana.AllowEmbedding = renderer == RendererGrafana
			data, err := Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			assertPretty(t, data)
			loaded, err := Unmarshal(data)
			if err != nil {
				t.Fatal(err)
			}
			again, err := Marshal(loaded)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, again) {
				t.Fatalf("resave changed bytes\n%s\n%s", data, again)
			}
			if loaded.GraphRenderer != renderer || loaded.Grafana.URL != cfg.Grafana.URL {
				t.Fatalf("loaded = %+v", loaded.Grafana)
			}
		}
		if _, err := Unmarshal([]byte("{\"graphRenderer\":\"svg\"}\n")); err == nil {
			t.Fatal("bad renderer was accepted")
		}
	})

	t.Run("home: a graph selection survives a pretty-JSON round trip", func(t *testing.T) {
		cfg := Default()
		cfg.Targets = []Target{{
			Name:          "router",
			Address:       "192.0.2.10",
			Display:       DisplayGraph,
			UplinkMetrics: []string{UplinkMin, UplinkAvg, UplinkMax, UplinkLoss},
			SNMP: &SNMP{
				Community: "public",
				Interfaces: []Interface{{
					Name:      "eth0",
					Metrics:   []string{IfaceIn, IfaceOut},
					Bandwidth: &Threshold{Warn: 1000, Critical: 100000},
				}},
			},
		}, {
			Name:    "pi",
			Address: "192.0.2.11",
		}}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		loaded, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Marshal(loaded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, again) {
			t.Fatalf("resave changed bytes\n%s\n%s", data, again)
		}
		if loaded.Targets[0].Display != DisplayGraph {
			t.Fatalf("display = %q", loaded.Targets[0].Display)
		}
		if strings.Join(loaded.Targets[0].UplinkMetrics, ",") != "min,avg,max,loss" {
			t.Fatalf("uplink = %v", loaded.Targets[0].UplinkMetrics)
		}
		iface := loaded.Targets[0].SNMP.Interfaces[0]
		if iface.Name != "eth0" || strings.Join(iface.Metrics, ",") != "in,out" || iface.Bandwidth.Critical != 100000 {
			t.Fatalf("interface = %+v", iface)
		}
		if loaded.Targets[1].Display != DisplayStatus {
			t.Fatalf("new target display = %q", loaded.Targets[1].Display)
		}
	})
}

func TestValidateAndMarshalLeaveCallerUnchanged(t *testing.T) {
	t.Run("success fills defaults only in the result", func(t *testing.T) {
		cfg := callerOwnedConfig()
		snmp := cfg.Targets[1].SNMP
		sshCfg := cfg.Targets[1].SSH
		smart := sshCfg.SMART
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
		assertPretty(t, data)
		loaded, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(loaded.Targets[0].UplinkMetrics, ",") != "min,avg,max,loss" {
			t.Fatalf("uplink = %#v", loaded.Targets[0].UplinkMetrics)
		}
		sw := loaded.Targets[1]
		if sw.SNMP == nil || sw.SNMP.Port != DefaultSNMPPort || sw.SNMP.Version != SNMPV2c || sw.SNMP.Timeout != DefaultSNMPTimeout || sw.SNMP.Retries != DefaultSNMPRetries {
			t.Fatalf("snmp = %#v", sw.SNMP)
		}
		if strings.Join(sw.SNMP.Interfaces[0].Metrics, ",") != "in,out" {
			t.Fatalf("metrics = %#v", sw.SNMP.Interfaces[0].Metrics)
		}
		if sw.UplinkMetrics == nil || len(sw.UplinkMetrics) != 0 {
			t.Fatalf("snmp uplink = %#v", sw.UplinkMetrics)
		}
		if sw.SSH == nil || sw.SSH.Port != DefaultSSHPort || sw.SSH.Timeout != DefaultSSHTimeout || sw.SSH.SMART == nil || sw.SSH.SMART.Interval != DefaultSMARTInterval {
			t.Fatalf("ssh = %#v", sw.SSH)
		}
		if loaded.Checks()[0].Display != DisplayStatus || loaded.Checks()[0].Method != DefaultHTTPMethod || len(loaded.Checks()[0].Status) != 1 || loaded.Checks()[0].Status[0] != 200 {
			t.Fatalf("check = %#v", loaded.Checks()[0])
		}
		bundle, err := MarshalBundle(Bundle{Config: cfg})
		if err != nil {
			t.Fatal(err)
		}
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
		assertPretty(t, bundle)
	})

	t.Run("failure leaves nil slices and nested defaults untouched", func(t *testing.T) {
		cfg := callerOwnedConfig()
		cfg.Targets[0].Address = "bad address"
		snmp := cfg.Targets[1].SNMP
		sshCfg := cfg.Targets[1].SSH
		smart := sshCfg.SMART
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected an error")
		}
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
		if _, err := Marshal(cfg); err == nil {
			t.Fatal("expected an error")
		}
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
		if _, err := MarshalBundle(Bundle{Config: cfg}); err == nil {
			t.Fatal("expected an error")
		}
		assertCallerUntouched(t, cfg, snmp, sshCfg, smart)
	})
}

func callerOwnedConfig() Config {
	cfg := Default()
	cfg.KeyStore.Keys = []KeyRef{{ID: "edge"}}
	cfg.Targets = []Target{
		{
			Name:    "gw",
			Address: "192.0.2.1",
			Display: DisplayGraph,
		},
		{
			Name:    "sw",
			Address: "192.0.2.2",
			Display: DisplayGraph,
			SNMP: &SNMP{
				Community:  "public",
				Interfaces: []Interface{{Name: "eth0"}},
			},
			SSH: &SSH{
				User:    "ops",
				KeyID:   "edge",
				Profile: ProfileLinux,
				SMART:   &SMART{Enabled: true},
			},
		},
	}
	cfg.SetCheck(Check{
		Name: "web",
		Kind: KindHTTP,
		URL:  "https://example.com/health",
	})
	return cfg
}

func assertCallerUntouched(t *testing.T, cfg Config, snmp *SNMP, sshCfg *SSH, smart *SMART) {
	t.Helper()
	gw := cfg.Targets[0]
	if gw.UplinkMetrics != nil || gw.DownAfter != 0 || gw.UpAfter != 0 || gw.Display != DisplayGraph {
		t.Fatalf("graph target changed: %#v", gw)
	}
	sw := cfg.Targets[1]
	if sw.UplinkMetrics != nil || sw.DownAfter != 0 || sw.SNMP != snmp || sw.SSH != sshCfg || sshCfg.SMART != smart {
		t.Fatalf("nested target changed: %#v", sw)
	}
	if snmp.Port != 0 || snmp.Version != "" || snmp.Timeout != "" || snmp.Retries != 0 || snmp.Interfaces[0].Metrics != nil {
		t.Fatalf("snmp defaults written: %#v", snmp)
	}
	if sshCfg.Port != 0 || sshCfg.Timeout != "" || smart.Interval != "" {
		t.Fatalf("ssh defaults written: %#v smart %#v", sshCfg, smart)
	}
	check := cfg.Checks()[0]
	if check.Display != "" || check.Status != nil || check.Method != "" || check.Timeout != "" || check.DownAfter != 0 || check.UpAfter != 0 {
		t.Fatalf("check defaults written: %#v", check)
	}
}

func TestWriteAtomicSyncsBeforeAndAfterRename(t *testing.T) {
	prevFile, prevDir := fsutil.SyncFile, fsutil.SyncDir
	restore := func() { fsutil.SyncFile, fsutil.SyncDir = prevFile, prevDir }

	t.Run("syncs the temp file before rename and the directory after", func(t *testing.T) {
		t.Cleanup(restore)
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		old := Default()
		oldBytes, err := Marshal(old)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, oldBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		next := Default()
		next.Timezone = "UTC"
		want, err := Marshal(next)
		if err != nil {
			t.Fatal(err)
		}
		var order []string
		fsutil.SyncFile = func(f *os.File) error {
			order = append(order, "file")
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, oldBytes) {
				t.Fatal("file sync ran after the rename")
			}
			return prevFile(f)
		}
		fsutil.SyncDir = func(parent string) error {
			order = append(order, "dir")
			if parent != dir {
				t.Fatalf("parent = %s", parent)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("directory sync ran before the new bytes were renamed into place")
			}
			return prevDir(parent)
		}
		if err := Save(path, next); err != nil {
			t.Fatal(err)
		}
		if strings.Join(order, ",") != "file,dir" {
			t.Fatalf("sync order = %v", order)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("saved =\n%s", got)
		}
		assertPretty(t, got)
		assertNoTemps(t, dir, ".config-")
	})

	t.Run("file sync error leaves the previous file", func(t *testing.T) {
		t.Cleanup(restore)
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		old := []byte("{}\n")
		if err := os.WriteFile(path, old, 0o644); err != nil {
			t.Fatal(err)
		}
		syncFailed := errors.New("file sync failed")
		fsutil.SyncFile = func(*os.File) error { return syncFailed }
		fsutil.SyncDir = func(string) error {
			t.Fatal("directory sync ran after a file sync error")
			return nil
		}
		err := Save(path, Default())
		if !errors.Is(err, syncFailed) {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, old) {
			t.Fatalf("file = %q", got)
		}
		assertNoTemps(t, dir, ".config-")
	})

	t.Run("directory sync error is returned", func(t *testing.T) {
		t.Cleanup(restore)
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		syncFailed := errors.New("dir sync failed")
		fsutil.SyncFile = prevFile
		fsutil.SyncDir = func(string) error { return syncFailed }
		cfg := Default()
		cfg.Timezone = "UTC"
		err := Save(path, cfg)
		if !errors.Is(err, syncFailed) {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("renamed file =\n%s", got)
		}
		assertPretty(t, got)
		assertNoTemps(t, dir, ".config-")
	})
}

func assertNoTemps(t *testing.T, dir, prefix string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			t.Fatalf("temp file %s", entry.Name())
		}
	}
}

func assertPretty(t *testing.T, data []byte) {
	t.Helper()
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("missing trailing newline: %q", data)
	}
	if bytes.HasSuffix(data, []byte("\n\n")) {
		t.Fatal("more than one trailing newline")
	}
	if !bytes.HasSuffix(data, []byte("}\n")) {
		t.Fatalf("document = %q", data)
	}
	if bytes.Contains(data, []byte("\t")) || bytes.Contains(data, []byte("\r")) {
		t.Fatal("tab or carriage return in pretty JSON")
	}
	lines := bytes.Split(data[:len(data)-1], []byte("\n"))
	for _, line := range lines {
		if len(line) == 0 {
			t.Fatal("blank line")
		}
		n := 0
		for n < len(line) && line[n] == ' ' {
			n++
		}
		if n%2 != 0 {
			t.Fatalf("odd indent %d on %q", n, line)
		}
		if bytes.HasSuffix(line, []byte(" ")) {
			t.Fatalf("trailing space on %q", line)
		}
	}
}

func TestDependsOn(t *testing.T) {
	const chain = `{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1"},
    {"name": "switch", "address": "192.0.2.2", "dependsOn": "192.0.2.1"},
    {"name": "camera", "address": "192.0.2.3", "dependsOn": "192.0.2.2"}
  ]
}
`

	t.Run("config: a parent chain round-trips as pretty JSON", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(chain))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Targets[1].DependsOn != "192.0.2.1" || cfg.Targets[2].DependsOn != "192.0.2.2" {
			t.Fatalf("dependsOn gateway %q switch %q", cfg.Targets[1].DependsOn, cfg.Targets[2].DependsOn)
		}
		parents := cfg.Parents()
		if parents["switch"] != "gateway" || parents["camera"] != "switch" || parents["gateway"] != "" {
			t.Fatalf("parents %#v", parents)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		want := "      \"address\": \"192.0.2.3\",\n      \"dependsOn\": \"192.0.2.2\",\n      \"display\""
		if !bytes.Contains(data, []byte(want)) {
			t.Fatalf("camera object\n%s", data)
		}
		if bytes.Contains(data, []byte("\"dependsOn\": \"\"")) || bytes.Contains(data, []byte("\"dependsOn\": null")) {
			t.Fatalf("empty parent was written\n%s", data)
		}
		again, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		second, err := Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, second) {
			t.Fatalf("round trip\n%s\n%s", data, second)
		}
	})

	t.Run("config: a parent IP that is not a configured target fails validation", func(t *testing.T) {
		body := `{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1"},
    {"name": "camera", "address": "192.0.2.10", "dependsOn": "192.0.2.9"}
  ]
}
`
		_, err := Unmarshal([]byte(body))
		if err == nil || !strings.Contains(err.Error(), "dependsOn \"192.0.2.9\" is not a configured target") {
			t.Fatalf("error %v", err)
		}
	})

	t.Run("config: a parent that is not an IP fails validation", func(t *testing.T) {
		body := `{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1"},
    {"name": "camera", "address": "192.0.2.10", "dependsOn": "gateway"}
  ]
}
`
		_, err := Unmarshal([]byte(body))
		if err == nil || !strings.Contains(err.Error(), "dependsOn \"gateway\" is not an IP") {
			t.Fatalf("error %v", err)
		}
	})

	t.Run("config: a parent cycle is rejected", func(t *testing.T) {
		cases := []struct {
			name string
			body string
			want []string
		}{
			{
				name: "self",
				body: `{"targets":[{"name":"camera","address":"192.0.2.10","dependsOn":"192.0.2.10"}]}`,
				want: []string{"dependsOn cycle:", "camera -> camera"},
			},
			{
				name: "pair",
				body: `{"targets":[{"name":"a","address":"192.0.2.1","dependsOn":"192.0.2.2"},{"name":"b","address":"192.0.2.2","dependsOn":"192.0.2.1"}]}`,
				want: []string{"dependsOn cycle:", "a", "b"},
			},
			{
				name: "triple",
				body: `{"targets":[{"name":"a","address":"192.0.2.1","dependsOn":"192.0.2.3"},{"name":"b","address":"192.0.2.2","dependsOn":"192.0.2.1"},{"name":"c","address":"192.0.2.3","dependsOn":"192.0.2.2"}]}`,
				want: []string{"dependsOn cycle:", "a", "b", "c"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := Unmarshal([]byte(tc.body + "\n"))
				if err == nil {
					t.Fatal("cycle was accepted")
				}
				for _, part := range tc.want {
					if !strings.Contains(err.Error(), part) {
						t.Fatalf("error %v missing %q", err, part)
					}
				}
			})
		}
	})

	t.Run("config: a shared parent IP is rejected", func(t *testing.T) {
		body := `{
  "targets": [
    {"name": "gw-a", "address": "192.0.2.1"},
    {"name": "gw-b", "address": "192.0.2.1"},
    {"name": "camera", "address": "192.0.2.10", "dependsOn": "192.0.2.1"}
  ]
}
`
		_, err := Unmarshal([]byte(body))
		if err == nil || !strings.Contains(err.Error(), `duplicate address 192.0.2.1 on "gw-a" and "gw-b"`) {
			t.Fatalf("error %v", err)
		}
	})

	t.Run("config: parent spellings canonicalize onto the configured target", func(t *testing.T) {
		body := `{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1"},
    {"name": "v6", "address": "2001:db8::1"},
    {"name": "camera", "address": "192.0.2.10", "dependsOn": " ::ffff:192.0.2.1 "},
    {"name": "sensor", "address": "2001:db8::2", "dependsOn": "2001:db8:0:0:0:0:0:1"}
  ]
}
`
		cfg, err := Unmarshal([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Targets[2].DependsOn != "192.0.2.1" || cfg.Targets[3].DependsOn != "2001:db8::1" {
			t.Fatalf("canonical %+v %+v", cfg.Targets[2].DependsOn, cfg.Targets[3].DependsOn)
		}
		parents := cfg.Parents()
		if parents["camera"] != "gateway" || parents["sensor"] != "v6" {
			t.Fatalf("parents %#v", parents)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		if bytes.Contains(data, []byte("::ffff")) || bytes.Contains(data, []byte("2001:db8:0:0:0:0:0:1")) {
			t.Fatalf("non-canonical parent stayed in the file\n%s", data)
		}
	})

	t.Run("config: null dependsOn means no parent", func(t *testing.T) {
		cfg, err := Unmarshal([]byte("{\"targets\":[{\"name\":\"gateway\",\"address\":\"192.0.2.1\",\"dependsOn\":null}]}\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Targets[0].DependsOn != "" || len(cfg.Parents()) != 0 {
			t.Fatalf("dependsOn %#v parents %#v", cfg.Targets[0].DependsOn, cfg.Parents())
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("dependsOn")) {
			t.Fatalf("null parent was written\n%s", data)
		}
	})
}

func TestDisabled(t *testing.T) {
	t.Run("config: disabled round-trips as pretty JSON and false is omitted", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"nas","address":"192.0.2.12","disabled":true},{"name":"pi","address":"192.0.2.11"}]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Targets[0].Disabled || cfg.Targets[1].Disabled {
			t.Fatalf("disabled %#v %#v", cfg.Targets[0].Disabled, cfg.Targets[1].Disabled)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		if !bytes.Contains(data, []byte(`"disabled": true`)) {
			t.Fatalf("disabled missing\n%s", data)
		}
		if bytes.Contains(data, []byte(`"disabled": false`)) {
			t.Fatalf("false disabled was written\n%s", data)
		}
		again, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if !again.Targets[0].Disabled || again.Targets[1].Disabled {
			t.Fatalf("reload %#v %#v", again.Targets[0].Disabled, again.Targets[1].Disabled)
		}
	})

	t.Run("config: a disabled parent is skipped in Parents", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1"},
    {"name": "switch", "address": "192.0.2.2", "dependsOn": "192.0.2.1", "disabled": true},
    {"name": "camera", "address": "192.0.2.3", "dependsOn": "192.0.2.2"}
  ]
}`))
		if err != nil {
			t.Fatal(err)
		}
		parents := cfg.Parents()
		if parents["switch"] != "gateway" {
			t.Fatalf("switch parent %q", parents["switch"])
		}
		if parents["camera"] != "gateway" {
			t.Fatalf("camera parent %q, want gateway after skipping disabled switch", parents["camera"])
		}
	})

	t.Run("config: a disabled root leaves the child with no parent", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1", "disabled": true},
    {"name": "camera", "address": "192.0.2.3", "dependsOn": "192.0.2.1"}
  ]
}`))
		if err != nil {
			t.Fatal(err)
		}
		if parent := cfg.Parents()["camera"]; parent != "" {
			t.Fatalf("camera parent %q", parent)
		}
	})
}
