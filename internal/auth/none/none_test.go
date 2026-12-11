// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package none

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seanmcadam/barnacle/internal/auth"
)

func TestWrap(t *testing.T) {
	t.Run("auth none: GET / returns 200 with no cookie", func(t *testing.T) {
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write([]byte("ok")); err != nil {
				t.Errorf("write: %v", err)
			}
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		Authenticator{}.Wrap(next).ServeHTTP(rec, req)
		res := rec.Result()
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		if rec.Body.String() != "ok" {
			t.Fatalf("body %q", rec.Body.String())
		}
		if got := res.Header.Values("Set-Cookie"); len(got) != 0 {
			t.Fatalf("cookies %q", got)
		}
		if len(res.Cookies()) != 0 {
			t.Fatalf("parsed cookies %+v", res.Cookies())
		}
		if res.Header.Get("Set-Cookie") != "" {
			t.Fatal(res.Header.Get("Set-Cookie"))
		}
		for _, c := range res.Cookies() {
			if c.Name == auth.SessionCookie {
				t.Fatal("session cookie was set")
			}
		}
	})
}
