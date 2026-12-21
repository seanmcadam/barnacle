// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

func TestProbeApplyKeepsEarlierHost(t *testing.T) {
	t.Run("probe: saving host A's form after probing host B still applies A's report", func(t *testing.T) {
		h, path := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
		})
		csrf := csrfOf(t, editorGet(t, h, "/probe"))
		first := postFormCookie(t, h, "/probe", csrf, url.Values{"csrf": {csrf}, "host": {"192.0.2.10"}})
		firstBody := string(readBody(t, first))
		if first.StatusCode != http.StatusOK || !strings.Contains(firstBody, "Ping 192.0.2.10") {
			t.Fatalf("probe A %d %s", first.StatusCode, firstBody)
		}
		second := postFormCookie(t, h, "/probe", csrf, url.Values{"csrf": {csrf}, "host": {"192.0.2.20"}})
		secondBody := string(readBody(t, second))
		if second.StatusCode != http.StatusOK || !strings.Contains(secondBody, "Ping 192.0.2.20") {
			t.Fatalf("probe B %d %s", second.StatusCode, secondBody)
		}

		form := applyForm(firstBody)
		form.Set("csrf", csrf)
		form["suggestion"] = []string{"ping"}
		saved := postFormCookie(t, h, "/probe/apply", csrf, form)
		if saved.StatusCode != http.StatusOK {
			t.Fatalf("apply A %d %s", saved.StatusCode, readBody(t, saved))
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 1 || got.Targets[0].Address != "192.0.2.10" {
			t.Fatalf("saved %+v, want host A 192.0.2.10", got.Targets)
		}
	})

	t.Run("probe: API apply uses the token from the matching probe run", func(t *testing.T) {
		h, path := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
		})
		first := apiJSON(t, h, "/api/probe", `{"host":"192.0.2.10"}`, "")
		firstBody := readBody(t, first)
		if first.StatusCode != http.StatusOK {
			t.Fatalf("probe A %d %s", first.StatusCode, firstBody)
		}
		second := apiJSON(t, h, "/api/probe", `{"host":"192.0.2.20"}`, "")
		if second.StatusCode != http.StatusOK {
			t.Fatalf("probe B %d %s", second.StatusCode, readBody(t, second))
		}
		var probed struct {
			Host  string `json:"host"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(firstBody, &probed); err != nil {
			t.Fatal(err)
		}
		apply, err := json.Marshal(map[string]any{
			"ids": []string{"ping"}, "token": probed.Token, "host": probed.Host,
		})
		if err != nil {
			t.Fatal(err)
		}
		saved := apiJSON(t, h, "/api/probe/apply", string(apply), "")
		if saved.StatusCode != http.StatusOK {
			t.Fatalf("apply A %d %s", saved.StatusCode, readBody(t, saved))
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 1 || got.Targets[0].Address != "192.0.2.10" {
			t.Fatalf("saved %+v, want host A 192.0.2.10", got.Targets)
		}
	})
}

func applyForm(page string) url.Values {
	form := url.Values{}
	start := strings.Index(page, `action="/probe/apply"`)
	if start < 0 {
		return form
	}
	section := page[start:]
	if end := strings.Index(section, "</form>"); end >= 0 {
		section = section[:end]
	}
	for _, match := range hiddenInput.FindAllStringSubmatch(section, -1) {
		form.Set(match[1], match[2])
	}
	return form
}

func TestProbeApplyRejectsUnknownToken(t *testing.T) {
	h, path := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 12},
	})
	csrf := csrfOf(t, editorGet(t, h, "/probe"))
	probed := postFormCookie(t, h, "/probe", csrf, url.Values{"csrf": {csrf}, "host": {"192.0.2.10"}})
	if probed.StatusCode != http.StatusOK {
		t.Fatalf("probe %d %s", probed.StatusCode, readBody(t, probed))
	}
	saved := postFormCookie(t, h, "/probe/apply", csrf, url.Values{
		"csrf": {csrf}, "suggestion": {"ping"}, "token": {"missing"}, "host": {"192.0.2.10"},
	})
	if saved.StatusCode == http.StatusOK {
		t.Fatal("unknown token was applied")
	}
	got := mustConfig(t, readFile(t, path))
	if len(got.Targets) != 0 {
		t.Fatalf("config changed %+v", got.Targets)
	}
}

func TestProbeApplyRejectsHostMismatch(t *testing.T) {
	h, path := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 12},
	})
	csrf := csrfOf(t, editorGet(t, h, "/probe"))
	first := postFormCookie(t, h, "/probe", csrf, url.Values{"csrf": {csrf}, "host": {"192.0.2.10"}})
	form := applyForm(string(readBody(t, first)))
	form.Set("csrf", csrf)
	form.Set("host", "192.0.2.20")
	form["suggestion"] = []string{"ping"}
	saved := postFormCookie(t, h, "/probe/apply", csrf, form)
	if saved.StatusCode == http.StatusOK {
		t.Fatal("mismatched host was applied")
	}
	got := mustConfig(t, readFile(t, path))
	if len(got.Targets) != 0 {
		t.Fatalf("config changed %+v", got.Targets)
	}
}
