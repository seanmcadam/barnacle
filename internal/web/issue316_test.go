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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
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
