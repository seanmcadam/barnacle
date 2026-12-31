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
	"net/http"
	"net/http/httptest"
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

func TestPreflightAfterInstall(t *testing.T) {
	form := installForm{
		Name: "pc", Address: "192.0.2.20", Port: 22, User: "barnacle",
		KeyID: "pi", Profile: config.ProfileLinux, Save: true,
	}

	t.Run("install: a missing key is reported", func(t *testing.T) {
		s, _ := installCoverServer(t, nil, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/preflight/install", nil)
		s.preflightAfterInstall(rec, req, form, "", "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "key id is not in the key store") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: an unreadable private key is reported", func(t *testing.T) {
		s, _ := installCoverServer(t, badPEMStore{}, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", nil)
		req.Header.Set("Content-Type", "application/json")
		s.preflightAfterInstall(rec, req, form, "", "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "could not be read") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: an invalid profile fails preflight", func(t *testing.T) {
		keys, pin, runner := installCoverKeys(t)
		s, _ := installCoverServer(t, keys, runner)
		bad := form
		bad.Profile = "plan9"
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/preflight/install", nil)
		s.preflightAfterInstall(rec, req, bad, pin, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: an unconfirmed host key is refused", func(t *testing.T) {
		keys, _, runner := installCoverKeys(t)
		s, _ := installCoverServer(t, keys, runner)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/preflight/install", nil)
		s.preflightAfterInstall(rec, req, form, "", "key installed")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "before saving") && !strings.Contains(strings.ToLower(rec.Body.String()), "confirm") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: a failed check refuses the save", func(t *testing.T) {
		keys, pin, runner := installCoverKeys(t)
		s, _ := installCoverServer(t, keys, &fake.Runner{Key: runner.Key})
		save := form
		save.HostKey = pin
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", nil)
		req.Header.Set("Content-Type", "application/json")
		s.preflightAfterInstall(rec, req, save, pin, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "failed") && !strings.Contains(rec.Body.String(), "refused") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: a save without a config path is refused", func(t *testing.T) {
		keys, pin, runner := installCoverKeys(t)
		s, _ := installCoverServer(t, keys, runner)
		s.path = ""
		save := form
		save.HostKey = pin
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/preflight/install", nil)
		s.preflightAfterInstall(rec, req, save, pin, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "config") && !strings.Contains(rec.Body.String(), "path") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: a confirmed save writes the target and marks a new poll after restart", func(t *testing.T) {
		keys, pin, runner := installCoverKeys(t)
		s, path := installCoverServer(t, keys, runner)
		save := form
		save.HostKey = pin
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", nil)
		req.Header.Set("Content-Type", "application/json")
		s.preflightAfterInstall(rec, req, save, pin, "smart warning")
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, `"saved": true`) {
			t.Fatalf("status %d body %s", rec.Code, body)
		}
		if !strings.Contains(body, "after restart") {
			t.Fatalf("polling %s", body)
		}
		if !strings.Contains(body, "smart warning") {
			t.Fatalf("warning %s", body)
		}
		loaded, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(loaded.Config.Targets) != 1 || loaded.Config.Targets[0].Name != "pc" {
			t.Fatalf("saved %+v", loaded.Config.Targets)
		}
	})

	t.Run("install: saving an existing slot reports live polling", func(t *testing.T) {
		keys, pin, runner := installCoverKeys(t)
		s, path := installCoverServer(t, keys, runner)
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		cfg.Targets = []config.Target{{
			Name: "pc", Address: "192.0.2.20",
			SSH: &config.SSH{User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux, HostKey: pin, Timeout: "10s"},
		}}
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		s.cfg = cfg
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "pi", Pinned: pin})
		s.sshSlots = slots
		save := form
		save.HostKey = pin
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/preflight/install", nil)
		s.preflightAfterInstall(rec, req, save, pin, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "live") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	})
}

func installCoverServer(t *testing.T, keys keystore.KeyStore, runner ssh.Runner) (*Server, string) {
	t.Helper()
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store: f.store, Config: cfg, Clock: f.clk, Location: loc, Auth: f.authn,
		ConfigPath: path, Keys: keys, Runner: runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, path
}

func installCoverKeys(t *testing.T) (keystore.KeyStore, string, *fake.Runner) {
	t.Helper()
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := gossh.NewSignerFromKey(priv)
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
	out := map[string][]byte{osCmd: []byte("Linux\n"), root: []byte("1000\n")}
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
	return keys, gossh.FingerprintSHA256(host.PublicKey()), &fake.Runner{Key: host.PublicKey(), Out: out}
}

type badPEMStore struct{}

func (badPEMStore) Put(string, []byte) error { return nil }
func (badPEMStore) Get(string) ([]byte, error) {
	return []byte("not-a-key"), nil
}
func (badPEMStore) Delete(string) error     { return nil }
func (badPEMStore) List() ([]string, error) { return []string{"pi"}, nil }
