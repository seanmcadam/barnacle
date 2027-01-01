// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

func TestSSHLivenessLights(t *testing.T) {
	now := time.Date(2027, 1, 1, 15, 0, 0, 0, time.UTC)

	t.Run("home: no SSH configured leaves a reachable target green", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("core1", "172.18.3.17")
		f.sample(t, "core1", now, 0)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, green, up"`) {
			t.Fatalf("no-ssh light\n%s", body)
		}
	})

	t.Run("home: three SSH collector failures turn the light yellow and a success recovers it", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHOK, now.Add(-2*time.Second), 0)
		f.metric(t, "core1", model.MetricSSHOK, now.Add(-time.Second), 0)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, green, up"`) {
			t.Fatalf("two failures yellowed early\n%s", body)
		}
		f.metric(t, "core1", model.MetricSSHOK, now, 0)
		putNote(t, f, "core1", model.BlobSSHCollect, "ssh: connection reset by peer", now)
		body = mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `core1, yellow,`) || !strings.Contains(body, "ssh: connection reset by peer") {
			t.Fatalf("yellow light\n%s", body)
		}
		page := mustOK(t, f.handler(t), "/device/core1")
		if !strings.Contains(page, "ssh: connection reset by peer") || !strings.Contains(page, "since ") {
			t.Fatalf("target page\n%s", page)
		}
		f.metric(t, "core1", model.MetricSSHOK, now.Add(500*time.Millisecond), 1)
		putNote(t, f, "core1", model.BlobSSHCollect, "", time.Time{})
		body = mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, green, up"`) {
			t.Fatalf("recovery\n%s", body)
		}
	})

	t.Run("home: ping up and ssh banner down is red", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHBannerOK, now, 0)
		putNote(t, f, "core1", model.BlobSSHBanner, "ssh banner timeout", now)
		f.outage(t, model.Outage{Target: "core1", Start: now.Add(-time.Minute)})
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, red, down: ssh banner timeout"`) {
			t.Fatalf("banner down light\n%s", body)
		}
		if !strings.Contains(body, `title="core1 172.18.3.17: down: ssh banner timeout"`) {
			t.Fatalf("banner down tooltip\n%s", body)
		}
	})

	t.Run("home: a banner miss below downAfter is yellow", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHBannerOK, now, 0)
		putNote(t, f, "core1", model.BlobSSHBanner, "ssh banner timeout", now)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, yellow, ssh banner timeout"`) {
			t.Fatalf("banner miss light\n%s", body)
		}
	})

	t.Run("home: a banner miss without a stored reason still names the failure", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHBannerOK, now, 0)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, yellow, ssh banner failing"`) {
			t.Fatalf("unnamed banner miss\n%s", body)
		}
		f.outage(t, model.Outage{Target: "core1", Start: now.Add(-time.Minute)})
		body = mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, red, down: ssh banner failing"`) {
			t.Fatalf("unnamed banner down\n%s", body)
		}
	})

	t.Run("home: three SMART collector failures turn the light yellow", func(t *testing.T) {
		f := sshFixture(t, now)
		f.cfg.Targets[0].SSH.SMART = &config.SMART{Enabled: true, Interval: "1h"}
		f.cfg.Targets[0].CollectFailAfter = 0
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSMARTCollectOK, now.Add(-2*time.Second), 0)
		f.metric(t, "core1", model.MetricSMARTCollectOK, now.Add(-time.Second), 0)
		f.metric(t, "core1", model.MetricSMARTCollectOK, now, 0)
		putNote(t, f, "core1", model.BlobSMARTCollect, "smart: connection reset by peer", now.Add(-2*time.Second))
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `core1, yellow,`) || !strings.Contains(body, "smart: connection reset by peer") {
			t.Fatalf("smart yellow\n%s", body)
		}
		page := mustOK(t, f.handler(t), "/device/core1")
		if !strings.Contains(page, "smart: connection reset by peer") || !strings.Contains(page, "since ") {
			t.Fatalf("smart target page\n%s", page)
		}
	})

	t.Run("home: a corrupt collect note still yellows from the fail streak", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHOK, now.Add(-2*time.Second), 0)
		f.metric(t, "core1", model.MetricSSHOK, now.Add(-time.Second), 0)
		f.metric(t, "core1", model.MetricSSHOK, now, 0)
		if err := f.store.PutBlob(context.Background(), model.Blob{
			Target: f.identity("core1"), Kind: model.BlobSSHCollect, Time: now, Data: []byte("{"),
		}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "SSH collection failing") {
			t.Fatalf("corrupt note\n%s", body)
		}
	})

	t.Run("target: SSH and banner errors share the earliest start", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		putNote(t, f, "core1", model.BlobSSHCollect, "ssh: reset", now)
		putNote(t, f, "core1", model.BlobSSHBanner, "ssh banner timeout", now.Add(-time.Minute))
		page := mustOK(t, f.handler(t), "/device/core1")
		if !strings.Contains(page, "ssh: reset") || !strings.Contains(page, "ssh banner timeout") || !strings.Contains(page, "since ") {
			t.Fatalf("combined errors\n%s", page)
		}
	})

	t.Run("home: a successful banner sample leaves the light green", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHBannerOK, now, 1)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `aria-label="core1, green, up"`) {
			t.Fatalf("banner ok\n%s", body)
		}
	})

	t.Run("target: banner opt-out hides a stored banner error", func(t *testing.T) {
		off := false
		f := sshFixture(t, now)
		f.cfg.Targets[0].SSH.Banner = &off
		f.sample(t, "core1", now, 0)
		putNote(t, f, "core1", model.BlobSSHBanner, "ssh banner timeout", now)
		page := mustOK(t, f.handler(t), "/device/core1")
		if strings.Contains(page, "ssh banner timeout") {
			t.Fatalf("opt-out still showed banner error\n%s", page)
		}
	})

	t.Run("home: a collect-note read error is 500", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHOK, now.Add(-2*time.Second), 0)
		f.metric(t, "core1", model.MetricSSHOK, now.Add(-time.Second), 0)
		f.metric(t, "core1", model.MetricSSHOK, now, 0)
		f.store = failStore{Store: f.store, latestBlob: errStore}
		code, body := get(t, f.handler(t), "/")
		if code != 500 {
			t.Fatalf("collect note %d %s", code, body)
		}
	})

	t.Run("home: a SMART fail-streak read error is 500", func(t *testing.T) {
		f := sshFixture(t, now)
		f.cfg.Targets[0].SSH.SMART = &config.SMART{Enabled: true, Interval: "1h"}
		f.sample(t, "core1", now, 0)
		f.store = metricQueryFail{Store: f.store, metric: model.MetricSMARTCollectOK}
		code, body := get(t, f.handler(t), "/")
		if code != 500 {
			t.Fatalf("smart samples %d %s", code, body)
		}
	})

	t.Run("home: banner and collect store errors are 500", func(t *testing.T) {
		f := sshFixture(t, now)
		f.sample(t, "core1", now, 0)
		f.metric(t, "core1", model.MetricSSHBannerOK, now, 0)
		f.store = failStore{Store: f.store, latestBlob: errStore}
		code, body := get(t, f.handler(t), "/")
		if code != 500 {
			t.Fatalf("banner blob %d %s", code, body)
		}

		samples := sshFixture(t, now)
		samples.sample(t, "core1", now, 0)
		samples.store = failStore{Store: samples.store, querySamples: errStore}
		code, body = get(t, samples.handler(t), "/")
		if code != 500 {
			t.Fatalf("collect samples %d %s", code, body)
		}

		page := sshFixture(t, now)
		page.sample(t, "core1", now, 0)
		page.store = failStore{Store: page.store, latestBlob: errStore}
		code, body = get(t, page.handler(t), "/device/core1")
		if code != 500 {
			t.Fatalf("target blob %d %s", code, body)
		}
	})
}

func TestSSHLivenessEditor(t *testing.T) {
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1", DownAfter: 3, UpAfter: 2, CollectFailAfter: 4,
		SSH: &config.SSH{
			User: "monitor", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
			HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Timeout: "10s",
			BannerTimeout: "4s",
		},
	}}
	h, path := editorHandler(t, cfg)
	page := editorGet(t, h, "/config?edit=gw")
	body := string(readBody(t, page))
	_ = page.Body.Close()
	if !strings.Contains(body, `name="collectFailAfter" value="4"`) || !strings.Contains(body, `name="sshBannerTimeout" value="4s"`) {
		t.Fatalf("edit form\n%s", body)
	}
	token := csrfOf(t, editorGet(t, h, "/config?edit=gw"))
	saved := postFormCookie(t, h, "/config/target", token, url.Values{
		"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
		"display": {config.DisplayStatus},
		"sshSet":  {"1"}, "ssh": {"1"}, "sshUser": {"monitor"}, "keyId": {"pi"}, "profile": {config.ProfileLinux},
		"hostKey":   {"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		"sshBanner": {"0"}, "sshBannerTimeout": {"6s"}, "collectFailAfter": {"5"},
	})
	if saved.StatusCode != http.StatusSeeOther && saved.StatusCode != http.StatusOK {
		t.Fatalf("save %d %s", saved.StatusCode, readBody(t, saved))
	}
	_ = saved.Body.Close()
	got := mustConfig(t, readFile(t, path)).Targets[0]
	if got.CollectFailAfter != 5 || got.SSH == nil || got.SSH.BannerOn() || got.SSH.BannerTimeout != "6s" {
		t.Fatalf("saved %+v %+v", got.CollectFailAfter, got.SSH)
	}

	bad := postFormCookie(t, h, "/config/target", token, url.Values{
		"csrf": {token}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
		"display": {config.DisplayStatus},
		"sshSet":  {"1"}, "ssh": {"1"}, "sshUser": {"monitor"}, "keyId": {"pi"}, "profile": {config.ProfileLinux},
		"hostKey":          {"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		"collectFailAfter": {"nope"},
	})
	if bad.StatusCode == http.StatusSeeOther {
		t.Fatal("invalid collectFailAfter saved")
	}
	_ = bad.Body.Close()
}

func sshFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.cfg.Targets = append(f.cfg.Targets, config.Target{
		Name: "core1", Address: "172.18.3.17", DownAfter: 3, UpAfter: 2, CollectFailAfter: 3,
		SSH: &config.SSH{User: "barnacle", Port: 22, KeyID: "edge", Profile: config.ProfileLinux, Timeout: "10s", BannerTimeout: "5s"},
	})
	return f
}

type metricQueryFail struct {
	storage.Store
	metric string
}

func (s metricQueryFail) QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error) {
	if series.Name == s.metric {
		return nil, errStore
	}
	return s.Store.QuerySamples(ctx, series, start, end)
}

func putNote(t *testing.T, f *fixture, name, kind, errText string, since time.Time) {
	t.Helper()
	data, err := json.Marshal(model.CollectNote{Error: errText, Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutBlob(context.Background(), model.Blob{
		Target: f.identity(name), Kind: kind, Time: f.now, Data: data,
	}); err != nil {
		t.Fatal(err)
	}
}
