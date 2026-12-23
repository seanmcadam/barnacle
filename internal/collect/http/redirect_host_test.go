// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package httpcheck_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpcheck "github.com/seanmcadam/barnacle/internal/collect/http"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestRedirectSameHost(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("other"))
	}))
	t.Cleanup(other.Close)

	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/done", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	col := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL + "/go", Timeout: 2 * time.Second,
		Status: []int{http.StatusOK}, FollowRedirects: true,
	})
	got := mustCollect(t, col)
	values := sampleValues(t, got, "127.0.0.1")
	if values[model.MetricHTTPOK] == 1 {
		t.Fatalf("cross-host redirect was followed: %+v", got)
	}
}
