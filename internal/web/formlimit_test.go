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
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseFormLimit(t *testing.T) {
	body := strings.Repeat("a", 32)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("v="+body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	if err := parseForm(rec, req, 16); err == nil {
		t.Fatal("oversized form accepted")
	}

	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("v=ok"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := parseForm(nil, req, maxFormBytes); err != nil {
		t.Fatal(err)
	}
	if req.FormValue("v") != "ok" {
		t.Fatalf("form %q", req.FormValue("v"))
	}
}

func TestWriteJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusCreated, map[string]string{"html": "<b>ok</b>"})
	res := rec.Result()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("content-type %q", res.Header.Get("Content-Type"))
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache-control %q", res.Header.Get("Cache-Control"))
	}
	var body map[string]string
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["html"] != "<b>ok</b>" {
		t.Fatalf("escaped or missing html %q", body["html"])
	}
	if !strings.Contains(rec.Body.String(), "\n") {
		t.Fatalf("json is not pretty-printed\n%s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	promOK(rec, map[string]string{"result": "ok"})
	res = rec.Result()
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("prom cache-control %q", res.Header.Get("Cache-Control"))
	}
	var prom map[string]any
	if err := json.NewDecoder(res.Body).Decode(&prom); err != nil {
		t.Fatal(err)
	}
	if prom["status"] != "success" {
		t.Fatalf("prom %+v", prom)
	}
}
