// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	gossh "golang.org/x/crypto/ssh"
)

func TestMergePreflightSSH(t *testing.T) {
	prev := &config.SSH{
		User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
		HostKey: "old", Timeout: "30s", From: "192.0.2.10", WarnAck: true,
		SMART: &config.SMART{
			Enabled: true, Interval: "6h",
			Temperature: &config.Threshold{Warn: 40, Critical: 55},
		},
	}
	form := preflightForm{
		User: "monitor", Port: 2222, KeyID: "pi", Profile: config.ProfileLinux, SMART: true,
	}

	t.Run("preflight: a save keeps timeout, from, interval, and temperature", func(t *testing.T) {
		got := mergePreflightSSH(prev, form, "new-pin")
		if got.User != "monitor" || got.Port != 2222 || got.HostKey != "new-pin" || got.Timeout != "30s" || got.From != "192.0.2.10" {
			t.Fatalf("%+v", got)
		}
		if got.SMART == nil || !got.SMART.Enabled || got.SMART.Interval != "6h" {
			t.Fatalf("smart %+v", got.SMART)
		}
		if got.SMART.Temperature == nil || got.SMART.Temperature.Critical != 55 {
			t.Fatalf("temperature %+v", got.SMART.Temperature)
		}
		got.SMART.Temperature.Critical = 1
		if prev.SMART.Temperature.Critical != 55 {
			t.Fatal("temperature aliased the stored threshold")
		}
	})

	t.Run("preflight: SMART off keeps the interval and a submitted from replaces it", func(t *testing.T) {
		off := form
		off.SMART = false
		off.fromSet = true
		off.From = ""
		got := mergePreflightSSH(prev, off, "new-pin")
		if got.From != "" || got.Timeout != "30s" {
			t.Fatalf("from %q timeout %s", got.From, got.Timeout)
		}
		if got.SMART == nil || got.SMART.Enabled || got.SMART.Interval != "6h" || got.SMART.Temperature == nil {
			t.Fatalf("smart %+v", got.SMART)
		}
		off.From = "198.51.100.10"
		got = mergePreflightSSH(prev, off, "new-pin")
		if got.From != "198.51.100.10" {
			t.Fatalf("from %q", got.From)
		}
	})

	t.Run("preflight: a new monitor gets the default timeout and SMART interval", func(t *testing.T) {
		got := mergePreflightSSH(nil, form, "pin")
		if got.Timeout != config.DefaultSSHTimeout || got.From != "" {
			t.Fatalf("%+v", got)
		}
		if got.SMART == nil || !got.SMART.Enabled || got.SMART.Interval != config.DefaultSMARTInterval || got.SMART.Temperature != nil {
			t.Fatalf("smart %+v", got.SMART)
		}
		plain := form
		plain.SMART = false
		got = mergePreflightSSH(nil, plain, "pin")
		if got.SMART != nil || got.Timeout != config.DefaultSSHTimeout {
			t.Fatalf("%+v", got)
		}
	})
}

func TestPreflightSaveKeepsSSH(t *testing.T) {
	runner, pin := passingRunner(t)

	t.Run("preflight: saving without from keeps timeout, from, and a custom SMART interval", func(t *testing.T) {
		h, path := preflightHandler(t, sshTarget(pin), runner)
		body := `{"name":"pc","address":"192.0.2.21","port":22,"user":"monitor","keyId":"pi","profile":"linux","smart":true,"save":true,"hostKey":"` + pin + `"}`
		res := preflightJSONPost(t, h, "/api/preflight", body)
		got := savedSSH(t, res, path)
		if got.User != "monitor" || got.Timeout != "30s" || got.From != "192.0.2.10" || got.HostKey != pin {
			t.Fatalf("%+v", got)
		}
		if got.SMART == nil || !got.SMART.Enabled || got.SMART.Interval != "6h" || got.SMART.Temperature != nil {
			t.Fatalf("smart %+v", got.SMART)
		}
		if got.WarnAck {
			t.Fatal("acknowledge was set without being posted")
		}
		cfg := mustConfig(t, readFile(t, path))
		if cfg.Targets[0].Address != "192.0.2.21" || cfg.Targets[1].Name != "other" || cfg.Targets[1].SSH.Timeout != "15s" {
			t.Fatalf("targets %+v %+v", cfg.Targets[0].Address, cfg.Targets[1].SSH)
		}
	})

	t.Run("preflight: the HTML form has no from, timeout, or interval inputs", func(t *testing.T) {
		h, path := preflightHandler(t, sshTarget(pin), runner)
		form := url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "keyId": {"pi"}, "profile": {"linux"},
			"smart": {"1"}, "save": {"1"}, "hostKey": {pin},
		}
		res := preflightFormPost(t, h, form)
		page := string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(page, "Saved.") {
			t.Fatalf("status %d %s", res.StatusCode, page)
		}
		cfg := mustConfig(t, readFile(t, path))
		got := cfg.Targets[0].SSH
		if got.Timeout != "30s" || got.From != "192.0.2.10" || got.SMART == nil || got.SMART.Interval != "6h" || !got.SMART.Enabled {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("preflight: an explicit from updates, and an empty from clears", func(t *testing.T) {
		h, path := preflightHandler(t, sshTarget(pin), runner)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","profile":"linux","from":"198.51.100.10","smart":true,"save":true,"hostKey":"`+pin+`"}`)
		got := savedSSH(t, res, path)
		if got.From != "198.51.100.10" || got.Timeout != "30s" || got.SMART.Interval != "6h" {
			t.Fatalf("%+v", got)
		}
		res = preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","profile":"linux","from":"","smart":true,"save":true,"hostKey":"`+pin+`"}`)
		got = savedSSH(t, res, path)
		if got.From != "" || got.Timeout != "30s" {
			t.Fatalf("cleared %+v", got)
		}
	})

	t.Run("preflight: unchecking SMART keeps interval and temperature", func(t *testing.T) {
		cfg := sshTarget(pin)
		cfg.Targets[0].SSH.SMART.Temperature = &config.Threshold{Warn: 40, Critical: 55}
		h, path := preflightHandler(t, cfg, runner)
		form := url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "keyId": {"pi"}, "profile": {"linux"}, "save": {"1"}, "hostKey": {pin},
		}
		res := preflightFormPost(t, h, form)
		if res.StatusCode != http.StatusOK || !strings.Contains(string(readBody(t, res)), "Saved.") {
			t.Fatalf("status %d %s", res.StatusCode, readBody(t, res))
		}
		got := mustConfig(t, readFile(t, path)).Targets[0].SSH
		if got.SMART == nil || got.SMART.Enabled || got.SMART.Interval != "6h" || got.SMART.Temperature == nil || got.SMART.Temperature.Critical != 55 {
			t.Fatalf("%+v", got.SMART)
		}
		if got.Timeout != "30s" || got.From != "192.0.2.10" {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("preflight: a new target still gets the default timeout and interval", func(t *testing.T) {
		h, path := preflightHandler(t, sshTarget(pin), runner)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"nas","address":"192.0.2.30","user":"barnacle","keyId":"pi","profile":"linux","smart":true,"save":true,"hostKey":"`+pin+`"}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"saved": true`) {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		cfg := mustConfig(t, readFile(t, path))
		var nas *config.SSH
		for i := range cfg.Targets {
			if cfg.Targets[i].Name == "nas" {
				nas = cfg.Targets[i].SSH
			}
		}
		if nas == nil || nas.Timeout != config.DefaultSSHTimeout || nas.From != "" || nas.SMART == nil || nas.SMART.Interval != config.DefaultSMARTInterval {
			t.Fatalf("%+v", nas)
		}
		if cfg.Targets[0].SSH.Timeout != "30s" || cfg.Targets[0].SSH.From != "192.0.2.10" {
			t.Fatal("existing target changed")
		}
	})
}

func TestPreflightRequiresHostKeyConfirm(t *testing.T) {
	runner, pin := passingRunner(t)

	t.Run("preflight: a new host key is shown and is not saved until it is confirmed", func(t *testing.T) {
		h, path := preflightHandler(t, config.Default(), runner)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"nas","address":"192.0.2.30","user":"barnacle","keyId":"pi","profile":"linux","save":true}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		if !strings.Contains(string(body), pin) || strings.Contains(string(body), `"saved": true`) {
			t.Fatalf("unconfirmed save: %s", body)
		}
		cfg := mustConfig(t, readFile(t, path))
		if len(cfg.Targets) != 0 {
			t.Fatalf("saved without confirm: %+v", cfg.Targets)
		}
		res = preflightJSONPost(t, h, "/api/preflight", `{"name":"nas","address":"192.0.2.30","user":"barnacle","keyId":"pi","profile":"linux","save":true,"hostKey":"`+pin+`"}`)
		got := savedSSHNamed(t, res, path, "nas")
		if got.HostKey != pin {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("preflight: a confirmed fingerprint that does not match is refused", func(t *testing.T) {
		h, path := preflightHandler(t, config.Default(), runner)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"nas","address":"192.0.2.30","user":"barnacle","keyId":"pi","profile":"linux","save":true,"hostKey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)
		body := readBody(t, res)
		if strings.Contains(string(body), `"saved": true`) {
			t.Fatalf("mismatch saved: %s", body)
		}
		cfg := mustConfig(t, readFile(t, path))
		if len(cfg.Targets) != 0 {
			t.Fatalf("mismatch stored: %+v", cfg.Targets)
		}
	})
}

func savedSSHNamed(t *testing.T, res *http.Response, path, name string) config.SSH {
	t.Helper()
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", res.StatusCode, body)
	}
	var payload struct {
		Saved bool   `json:"saved"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Saved || payload.Error != "" {
		t.Fatalf("not saved: %s", body)
	}
	cfg := mustConfig(t, readFile(t, path))
	for _, target := range cfg.Targets {
		if target.Name == name && target.SSH != nil {
			return *target.SSH
		}
	}
	t.Fatalf("missing %s", name)
	return config.SSH{}
}

func sshTarget(pin string) config.Config {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{
		{
			Name: "pc", Address: "192.0.2.20",
			SSH: &config.SSH{
				User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
				HostKey: pin, Timeout: "30s", From: "192.0.2.10", WarnAck: true,
				SMART: &config.SMART{Enabled: true, Interval: "6h"},
			},
		},
		{
			Name: "other", Address: "192.0.2.40",
			SSH: &config.SSH{
				User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
				HostKey: pin, Timeout: "15s",
			},
		},
	}
	return cfg
}

func preflightHandler(t *testing.T, cfg config.Config, runner ssh.Runner) (http.Handler, string) {
	t.Helper()
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Unmarshal(readFile(t, path))
	if err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc, Auth: f.authn,
		ConfigPath: path, Keys: keys, Runner: runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path
}

func preflightJSONPost(t *testing.T, h http.Handler, path, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Barnacle-Request", "1")
	return do(t, h, req)
}

func preflightFormPost(t *testing.T, h http.Handler, form url.Values) *http.Response {
	t.Helper()
	token := csrfFromGET(t, h, "/preflight")
	if form.Get("csrf") == "" {
		form = cloneValues(form)
		form.Set("csrf", token)
	}
	req := httptest.NewRequest(http.MethodPost, "/preflight", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	return do(t, h, req)
}

func savedSSH(t *testing.T, res *http.Response, path string) config.SSH {
	t.Helper()
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", res.StatusCode, body)
	}
	var payload struct {
		Saved bool   `json:"saved"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Saved || payload.Error != "" {
		t.Fatalf("not saved: %s", body)
	}
	cfg := mustConfig(t, readFile(t, path))
	if cfg.Targets[0].SSH == nil {
		t.Fatal("missing ssh")
	}
	return *cfg.Targets[0].SSH
}

func passingRunner(t *testing.T) (*fake.Runner, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sections, err := ssh.PollSections(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	osCmd, err := ssh.OSCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ssh.RootCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{
		osCmd: []byte("Linux\n"),
		root:  []byte("1000\n"),
	}
	bodies := map[string][]byte{
		"loadavg": []byte("0.1 0.2 0.3 1/2 3\n"),
		"stat":    []byte("cpu  1 0 1 10 0 0 0 0\n"),
		"meminfo": []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n"),
		"netdev":  []byte("eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n"),
		"df":      []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 40 50 45% /\n"),
	}
	for _, section := range sections {
		out[section.Command] = bodies[section.Name]
	}
	out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4 2023-08-01 r5530 [x86_64-linux] (local build)\n")
	out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`)
	disk, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
	if err != nil {
		t.Fatal(err)
	}
	out[disk] = []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
	return &fake.Runner{Key: signer.PublicKey(), Out: out}, gossh.FingerprintSHA256(signer.PublicKey())
}
