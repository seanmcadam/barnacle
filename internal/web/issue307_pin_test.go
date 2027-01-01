// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/probe"
	probefake "github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	gossh "golang.org/x/crypto/ssh"
)

func TestIssue307HostnamePinCanonicalIP(t *testing.T) {
	resolve := issue307Resolve(map[string]string{
		"nas.example":  "192.0.2.20",
		"nas6.example": "2001:db8::20",
		"dual.example": "192.0.2.20",
	})

	t.Run("scan: a hostname target scanned by its canonical IP rejects a different host key", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", saved), presented, resolve, nil)
		body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("scan: confirming a different host key still fails closed", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", saved), presented, resolve, nil)
		presentedPin := gossh.FingerprintSHA256(presented.PublicKey())
		body := issue307Scan(t, h, "/device/192.0.2.20/scan", presentedPin)
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("probe: a hostname target probed by its canonical IP rejects a different host key", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", saved), presented, resolve, nil)
		body := issue307Probe(t, h, "192.0.2.20")
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("probe: an IP target probed by a hostname that resolves to it rejects a different host key", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas", "192.0.2.20", saved), presented, resolve, nil)
		body := issue307Probe(t, h, "nas.example")
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("scan: a matching pin is used for a hostname target scanned by its canonical IP", func(t *testing.T) {
		presented := hostSigner(t)
		saved := gossh.FingerprintSHA256(presented.PublicKey())
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", saved), presented, resolve, nil)
		body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
		if strings.Contains(body, "confirm the host key fingerprint") || strings.Contains(body, "does not match pinned") {
			t.Fatalf("matching pin was not used\n%s", body)
		}
		if !strings.Contains(body, "confirmed SHA256:") || strings.Contains(body, `class="error"`) {
			t.Fatalf("scan missing matching pin %s\n%s", saved, body)
		}
		assertSavedPin(t, path, saved)
	})

	t.Run("scan: no pin keeps TOFU confirmation for a hostname target", func(t *testing.T) {
		presented := hostSigner(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", ""), presented, resolve, nil)
		body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
		if !strings.Contains(body, "confirm the host key fingerprint") {
			t.Fatalf("unpinned hostname target lost TOFU\n%s", body)
		}
		got := mustConfig(t, readFile(t, path))
		if got.Targets[0].SSH == nil || got.Targets[0].SSH.HostKey != "" {
			t.Fatalf("TOFU scan wrote a pin %+v", got.Targets[0].SSH)
		}
	})

	t.Run("scan: IPv6 canonical address uses the hostname pin", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas6", "nas6.example", saved), presented, resolve, nil)
		body := issue307Scan(t, h, "/device/2001:db8::20/scan", "")
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("scan: the preferred IPv4 of a dual-stack name uses the pin", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("dual", "dual.example", saved), presented, resolve, nil)
		body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("scan: a renamed hostname target still uses the saved pin", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("storage", "nas.example", saved), presented, resolve, nil)
		body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
		assertPinMismatch(t, body)
		assertSavedPin(t, path, saved)
	})

	t.Run("preflight: hostname target tested by canonical IP rejects a different host key", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", saved), presented, resolve, nil)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"nas","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`)
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "does not match pinned") {
			t.Fatalf("preflight %d %s", res.StatusCode, body)
		}
		assertSavedPin(t, path, saved)
	})

	t.Run("preflight: unnamed hostname target tested by canonical IP rejects a different host key", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		cfg := issue307Target("", "nas.example", saved)
		h, path := issue307Handler(t, cfg, presented, resolve, nil)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"nas.example","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`)
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "does not match pinned") {
			t.Fatalf("unnamed preflight %d %s", res.StatusCode, body)
		}
		assertSavedPin(t, path, saved)
	})

	t.Run("preflight: no pin keeps TOFU confirmation", func(t *testing.T) {
		presented := hostSigner(t)
		h, _ := issue307Handler(t, issue307Target("nas", "nas.example", ""), presented, resolve, nil)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"nas","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`)
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "presented ") || strings.Contains(body, "does not match pinned") {
			t.Fatalf("preflight TOFU %d %s", res.StatusCode, body)
		}
	})

	t.Run("install: hostname target installed by canonical IP rejects a different host key", func(t *testing.T) {
		saved, presented := distinctHostKeys(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", saved), presented, resolve, &fake.Password{Key: presented.PublicKey()})
		res := apiInstall(t, h, `{"name":"nas","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "host key") {
			t.Fatalf("install %d %s", res.StatusCode, body)
		}
		if strings.Contains(body, "secret-value") {
			t.Fatal("password leaked")
		}
		assertSavedPin(t, path, saved)
	})

	t.Run("install: no pin keeps TOFU confirmation", func(t *testing.T) {
		presented := hostSigner(t)
		h, path := issue307Handler(t, issue307Target("nas", "nas.example", ""), presented, resolve, &fake.Password{Key: presented.PublicKey()})
		res := apiInstall(t, h, `{"name":"nas","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "confirm the host key fingerprint") {
			t.Fatalf("install TOFU %d %s", res.StatusCode, body)
		}
		got := mustConfig(t, readFile(t, path))
		if got.Targets[0].SSH == nil || got.Targets[0].SSH.HostKey != "" {
			t.Fatalf("TOFU install wrote a pin %+v", got.Targets[0].SSH)
		}
	})
}

func TestSSHPinForHostLookup(t *testing.T) {
	saved, _ := distinctHostKeys(t)
	cfg := issue307Target("nas", "nas.example", saved)
	cfg.Targets = append([]config.Target{{
		Name: "switch", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
	}}, cfg.Targets...)
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store: f.store, Config: cfg, Clock: f.clk, Location: loc, Auth: f.authn,
		Resolve: issue307Resolve(map[string]string{"nas.example": "192.0.2.20"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.sshPinForHost(""); got != "" {
		t.Fatalf("empty host pin %q", got)
	}
	if got := srv.sshPinForHost("192.0.2.99"); got != "" {
		t.Fatalf("unknown host pin %q", got)
	}
	if got := srv.sshPinForHost("192.0.2.20"); got != saved {
		t.Fatalf("canonical pin %q", got)
	}
	if got := srv.pinnedHostKey("nas", "192.0.2.20"); got != saved {
		t.Fatalf("name pin %q", got)
	}
	if got := srv.pinnedHostKey("missing", "192.0.2.20"); got != saved {
		t.Fatalf("address fallback pin %q", got)
	}
}

func issue307Scan(t *testing.T, h http.Handler, path, hostKey string) string {
	t.Helper()
	csrf := csrfOf(t, editorGet(t, h, path))
	form := url.Values{"csrf": {csrf}}
	if hostKey != "" {
		form.Set("hostKey", hostKey)
	}
	scanned := postFormCookie(t, h, path, csrf, form)
	body := string(readBody(t, scanned))
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, body)
	}
	return body
}

func issue307Probe(t *testing.T, h http.Handler, host string) string {
	t.Helper()
	res := apiJSON(t, h, "/api/probe", `{"host":"`+host+`"}`, "")
	body := readBody(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("probe %d %s", res.StatusCode, body)
	}
	var report probe.Report
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatal(err)
	}
	var blocked string
	for _, sug := range report.Suggestions {
		if sug.Kind == "ssh" {
			blocked = sug.Blocked
			if sug.Preflight != nil {
				for _, check := range sug.Preflight.Checks {
					blocked += " " + check.Detail
				}
			}
		}
	}
	if blocked == "" {
		t.Fatalf("probe missing SSH suggestion %s", body)
	}
	return blocked
}

func assertPinMismatch(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "confirm the host key fingerprint") {
		t.Fatalf("saved pin ignored; asked to confirm a new key\n%s", body)
	}
	if !strings.Contains(body, "does not match pinned") {
		t.Fatalf("did not fail closed on the changed host key\n%s", body)
	}
}

func assertSavedPin(t *testing.T, path, pin string) {
	t.Helper()
	got := mustConfig(t, readFile(t, path))
	if len(got.Targets) != 1 || got.Targets[0].SSH == nil || got.Targets[0].SSH.HostKey != pin {
		t.Fatalf("saved pin %+v", got.Targets)
	}
}

func issue307Target(name, address, pin string) config.Config {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{{
		Name: name, Address: address, DownAfter: 1, UpAfter: 1,
		SSH: &config.SSH{
			User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
			HostKey: pin, Timeout: "15s",
		},
	}}
	return cfg
}

func issue307Resolve(table map[string]string) func(context.Context, string) (string, error) {
	return func(_ context.Context, host string) (string, error) {
		if ip, ok := table[host]; ok {
			return ip, nil
		}
		return "", errors.New("no such host")
	}
}

func distinctHostKeys(t *testing.T) (string, gossh.Signer) {
	t.Helper()
	saved := gossh.FingerprintSHA256(hostSigner(t).PublicKey())
	presented := hostSigner(t)
	if saved == gossh.FingerprintSHA256(presented.PublicKey()) {
		t.Fatal("test keys collided")
	}
	return saved, presented
}

func hostSigner(t *testing.T) gossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func issue307Handler(t *testing.T, cfg config.Config, presented gossh.Signer, resolve func(context.Context, string) (string, error), password ssh.PasswordRunner) (http.Handler, string) {
	t.Helper()
	runner, _ := passingRunner(t)
	runner.Key = presented.PublicKey()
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
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Keys: keys,
		Runner: runner, Resolve: resolve, Password: password,
		Transport: &probefake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_9.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolve != nil {
		for _, target := range loaded.Targets {
			if collect.LiteralIdentity(target.Address) == "" {
				srv.targetKey(target.Address)
			}
		}
	}
	return srv.Handler(), path
}
