// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const faviconLink = `<link rel="icon" href="/static/favicon.png" type="image/png" sizes="128x128">`

func TestFavicon(t *testing.T) {
	f := newFixture(t, wireNow())
	f.target("router", "192.0.2.10")
	f.sample(t, "router", wireNow(), 0)
	h := f.handler(t)

	t.Run("GET /favicon.ico returns the shell icon", func(t *testing.T) {
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
		defer func() { _ = res.Body.Close() }()
		body := mustRead(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if ct := res.Header.Get("Content-Type"); ct != "image/x-icon" {
			t.Fatalf("Content-Type %q", ct)
		}
		if !validICO(body) {
			t.Fatalf("favicon.ico is not a valid icon (%d bytes)", len(body))
		}
	})

	t.Run("GET /static/favicon.png returns the shell PNG", func(t *testing.T) {
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/static/favicon.png", nil))
		defer func() { _ = res.Body.Close() }()
		body := mustRead(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "image/png") {
			t.Fatalf("Content-Type %q", ct)
		}
		img, err := png.Decode(bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatalf("png: %v", err)
		}
		b := img.Bounds()
		if b.Dx() != 128 || b.Dy() != 128 {
			t.Fatalf("png size %dx%d", b.Dx(), b.Dy())
		}
	})

	t.Run("GET /static/favicon.ico returns the shell icon", func(t *testing.T) {
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/static/favicon.ico", nil))
		defer func() { _ = res.Body.Close() }()
		body := mustRead(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		ct := res.Header.Get("Content-Type")
		if ct != "image/x-icon" && ct != "image/vnd.microsoft.icon" {
			t.Fatalf("Content-Type %q", ct)
		}
		if !validICO(body) {
			t.Fatalf("static favicon.ico is not a valid icon (%d bytes)", len(body))
		}
	})

	t.Run("rendered pages include the shell favicon link", func(t *testing.T) {
		pages := []string{"/", "/status", "/config", "/logs", "/report", "/device/router", "/probe"}
		for _, path := range pages {
			body := mustOK(t, h, path)
			if !strings.Contains(body, faviconLink) {
				t.Fatalf("%s missing favicon link", path)
			}
			if !strings.Contains(body, "<head>") {
				t.Fatalf("%s missing head", path)
			}
		}
	})
}

func TestFaviconLinkInHeadTemplates(t *testing.T) {
	entries, err := fs.ReadDir(assets, "templates")
	if err != nil {
		t.Fatal(err)
	}
	foundHead := false
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".html") {
			continue
		}
		raw, err := assets.ReadFile("templates/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if !strings.Contains(body, "<head>") {
			continue
		}
		foundHead = true
		if !strings.Contains(body, faviconLink) {
			t.Fatalf("%s head missing favicon link", entry.Name())
		}
	}
	if !foundHead {
		t.Fatal("no HTML template defines a head")
	}
}

func validICO(body string) bool {
	b := []byte(body)
	if len(b) < 6 {
		return false
	}
	if binary.LittleEndian.Uint16(b[0:2]) != 0 || binary.LittleEndian.Uint16(b[2:4]) != 1 {
		return false
	}
	count := binary.LittleEndian.Uint16(b[4:6])
	if count == 0 || len(b) < 6+int(count)*16 {
		return false
	}
	for i := 0; i < int(count); i++ {
		entry := b[6+i*16 : 6+(i+1)*16]
		size := binary.LittleEndian.Uint32(entry[8:12])
		off := binary.LittleEndian.Uint32(entry[12:16])
		if size == 0 || int(off)+int(size) > len(b) {
			return false
		}
		payload := b[off : off+size]
		if len(payload) >= 8 && bytes.Equal(payload[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			if _, err := png.Decode(bytes.NewReader(payload)); err != nil {
				return false
			}
			continue
		}
		if len(payload) < 40 {
			return false
		}
	}
	return true
}
