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
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func probeCoverServer(t *testing.T) (*Server, http.Handler, *clock.Fake, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Timezone = "UTC"
	dir := t.TempDir()
	path := dir + "/config.json"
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
		Auth: f.authn, ConfigPath: path, Configs: dir + "/configs",
		Transport: &fake.Transport{Burst: parse.Burst{Reachable: true, Avg: 12}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.Handler(), f.clk, path
}

func TestProbeHoldExpiryAndCap(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	var hold probeHold
	hold.put("tok-a", "192.0.2.10", probe.Report{Host: "192.0.2.10"}, now)
	if _, ok := hold.get("tok-a", "192.0.2.10", now); !ok {
		t.Fatal("fresh token missing")
	}
	if _, ok := hold.get("", "192.0.2.10", now); ok {
		t.Fatal("empty token accepted")
	}
	if _, ok := hold.get("tok-a", "", now); ok {
		t.Fatal("empty host accepted")
	}
	if _, ok := hold.get("tok-a", "192.0.2.10", now.Add(probeMemory+time.Second)); ok {
		t.Fatal("expired token still held")
	}

	hold = probeHold{}
	hold.dropOldestLocked()
	for i := 0; i < probeHoldMax; i++ {
		hold.put(fmt.Sprintf("t%02d", i), "192.0.2.1", probe.Report{Host: "192.0.2.1"}, now.Add(time.Duration(i)*time.Second))
	}
	hold.put("t-new", "192.0.2.1", probe.Report{Host: "192.0.2.1"}, now.Add(time.Duration(probeHoldMax)*time.Second))
	if _, ok := hold.get("t00", "192.0.2.1", now.Add(time.Duration(probeHoldMax)*time.Second)); ok {
		t.Fatal("oldest run was kept past the cap")
	}
	if _, ok := hold.get("t-new", "192.0.2.1", now.Add(time.Duration(probeHoldMax)*time.Second)); !ok {
		t.Fatal("newest run missing")
	}

	hold = probeHold{}
	hold.put("b", "192.0.2.1", probe.Report{Host: "192.0.2.1"}, now)
	hold.put("a", "192.0.2.1", probe.Report{Host: "192.0.2.1"}, now)
	for i := 0; i < probeHoldMax-1; i++ {
		hold.put(fmt.Sprintf("n%02d", i), "192.0.2.1", probe.Report{Host: "192.0.2.1"}, now.Add(time.Second))
	}
	if _, ok := hold.get("a", "192.0.2.1", now.Add(time.Second)); ok {
		t.Fatal("same-time older token a should drop before b")
	}
	if _, ok := hold.get("b", "192.0.2.1", now.Add(time.Second)); !ok {
		t.Fatal("same-time token b dropped")
	}
}

func TestProbePostAndApplyErrors(t *testing.T) {
	t.Run("probe: form and API reject a missing host, bad JSON, and CSRF", func(t *testing.T) {
		_, h, _, _ := probeCoverServer(t)
		token := csrfFromGET(t, h, "/probe")
		empty := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {""}})
		if empty.StatusCode != http.StatusBadRequest || !strings.Contains(string(readBody(t, empty)), "empty host") {
			t.Fatalf("empty host %d", empty.StatusCode)
		}
		denied := postFormCookie(t, h, "/probe", token, url.Values{"host": {"192.0.2.10"}})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("form csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		noHeader := postRaw(t, h, "/api/probe", `{"host":"192.0.2.10"}`)
		if noHeader.StatusCode != http.StatusForbidden {
			t.Fatalf("api csrf %d %s", noHeader.StatusCode, readBody(t, noHeader))
		}
		bad := apiJSON(t, h, "/api/probe", `{`, "")
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("api json %d %s", bad.StatusCode, readBody(t, bad))
		}
		apiEmpty := apiJSON(t, h, "/api/probe", `{"host":""}`, "")
		if apiEmpty.StatusCode != http.StatusBadRequest {
			t.Fatalf("api empty %d %s", apiEmpty.StatusCode, readBody(t, apiEmpty))
		}
	})

	t.Run("probe: a cancelled request and a full outbound queue are refused", func(t *testing.T) {
		srv, h, _, _ := probeCoverServer(t)
		token := csrfFromGET(t, h, "/probe")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest(http.MethodPost, "/probe", strings.NewReader(url.Values{"csrf": {token}, "host": {"192.0.2.10"}}.Encode()))
		req = req.WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		canceled := do(t, h, req)
		if canceled.StatusCode != http.StatusBadRequest {
			t.Fatalf("canceled %d %s", canceled.StatusCode, readBody(t, canceled))
		}
		_ = canceled.Body.Close()

		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		busy := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"192.0.2.11"}})
		if busy.StatusCode != http.StatusBadRequest || !strings.Contains(string(readBody(t, busy)), errOutboundBusy.Error()) {
			t.Fatalf("busy %d", busy.StatusCode)
		}
	})

	t.Run("probe: apply rejects CSRF, bad JSON, a missing token, and a save error", func(t *testing.T) {
		_, h, clk, path := probeCoverServer(t)
		token := csrfFromGET(t, h, "/probe")
		probed := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"192.0.2.10"}})
		form := applyForm(string(readBody(t, probed)))
		form.Set("csrf", token)
		form["suggestion"] = []string{"ping"}

		denied := postFormCookie(t, h, "/probe/apply", token, url.Values{"suggestion": {"ping"}, "token": {form.Get("token")}, "host": {"192.0.2.10"}})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("apply csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		noHeader := postRaw(t, h, "/api/probe/apply", `{"ids":["ping"]}`)
		if noHeader.StatusCode != http.StatusForbidden {
			t.Fatalf("api apply csrf %d %s", noHeader.StatusCode, readBody(t, noHeader))
		}
		bad := apiJSON(t, h, "/api/probe/apply", `{`, "")
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("api apply json %d %s", bad.StatusCode, readBody(t, bad))
		}
		missing := postFormCookie(t, h, "/probe/apply", token, url.Values{"csrf": {token}, "suggestion": {"ping"}, "host": {"192.0.2.10"}})
		if missing.StatusCode != http.StatusBadRequest || !strings.Contains(string(readBody(t, missing)), "run the probe again") {
			t.Fatalf("missing token %d", missing.StatusCode)
		}

		clk.Advance(probeMemory + time.Second)
		expired := postFormCookie(t, h, "/probe/apply", token, form)
		if expired.StatusCode != http.StatusBadRequest || !strings.Contains(string(readBody(t, expired)), "run the probe again") {
			t.Fatalf("expired %d %s", expired.StatusCode, readBody(t, expired))
		}

		srv2, h2, clk2, path2 := probeCoverServer(t)
		_ = path
		token = csrfFromGET(t, h2, "/probe")
		first := apiJSON(t, h2, "/api/probe", `{"host":"192.0.2.20"}`, "")
		var probedJSON struct {
			Host  string `json:"host"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(readBody(t, first), &probedJSON); err != nil {
			t.Fatal(err)
		}
		srv2.apply = func(context.Context, config.Config) (ApplyResult, error) {
			return ApplyResult{}, errStore
		}
		apply, err := json.Marshal(map[string]any{"ids": []string{"ping"}, "token": probedJSON.Token, "host": probedJSON.Host})
		if err != nil {
			t.Fatal(err)
		}
		failed := apiJSON(t, h2, "/api/probe/apply", string(apply), "")
		if failed.StatusCode != http.StatusBadRequest {
			t.Fatalf("api apply save %d %s", failed.StatusCode, readBody(t, failed))
		}

		token = csrfFromGET(t, h2, "/probe")
		clk2.Advance(probe.RateWindow)
		formProbe := postFormCookie(t, h2, "/probe", token, url.Values{"csrf": {token}, "host": {"192.0.2.21"}})
		form = applyForm(string(readBody(t, formProbe)))
		form.Set("csrf", token)
		form["suggestion"] = []string{"ping"}
		formFail := postFormCookie(t, h2, "/probe/apply", token, form)
		if formFail.StatusCode != http.StatusBadRequest {
			t.Fatalf("form apply save %d %s", formFail.StatusCode, readBody(t, formFail))
		}
		_ = path2
	})

	t.Run("probe: the 33rd held run drops the first token", func(t *testing.T) {
		_, h, clk, path := probeCoverServer(t)
		var firstToken, firstHost string
		for i := 1; i <= probeHoldMax+1; i++ {
			host := fmt.Sprintf("192.0.2.%d", i)
			res := apiJSON(t, h, "/api/probe", fmt.Sprintf(`{"host":%q}`, host), "")
			body := readBody(t, res)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("probe %s %d %s", host, res.StatusCode, body)
			}
			var probed struct {
				Host  string `json:"host"`
				Token string `json:"token"`
			}
			if err := json.Unmarshal(body, &probed); err != nil {
				t.Fatal(err)
			}
			if i == 1 {
				firstToken, firstHost = probed.Token, probed.Host
			}
			clk.Advance(time.Second)
		}
		apply, err := json.Marshal(map[string]any{"ids": []string{"ping"}, "token": firstToken, "host": firstHost})
		if err != nil {
			t.Fatal(err)
		}
		dropped := apiJSON(t, h, "/api/probe/apply", string(apply), "")
		if dropped.StatusCode == http.StatusOK {
			t.Fatal("dropped token was applied")
		}
		_ = readBody(t, dropped)
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 0 {
			t.Fatalf("config changed %+v", got.Targets)
		}
	})
}
