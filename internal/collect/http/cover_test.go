// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package httpcheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	httpcheck "github.com/seanmcadam/barnacle/internal/collect/http"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestNewRejectsAndDefaults(t *testing.T) {
	if _, err := httpcheck.New(httpcheck.Options{URL: "http://127.0.0.1/", Timeout: time.Second}); err == nil {
		t.Fatal("missing name accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", Timeout: time.Second}); err == nil {
		t.Fatal("missing url accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", Method: "PUT", Timeout: time.Second}); err == nil {
		t.Fatal("PUT accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/"}); err == nil {
		t.Fatal("non-positive timeout accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", Method: http.MethodHead, Match: "ok", Timeout: time.Second}); err == nil {
		t.Fatal("HEAD match accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", Match: "ok", Timeout: time.Second}); err == nil {
		t.Fatal("match without kind accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", MatchKind: httpcheck.MatchSubstring, Timeout: time.Second}); err == nil {
		t.Fatal("empty substring accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", MatchKind: httpcheck.MatchRegex, Match: "(", Timeout: time.Second}); err == nil {
		t.Fatal("bad regex accepted")
	}
	if _, err := httpcheck.New(httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", MatchKind: "glob", Match: "ok", Timeout: time.Second}); err == nil {
		t.Fatal("unknown match kind accepted")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		if r.UserAgent() != "Barnacle" {
			t.Errorf("user agent %s", r.UserAgent())
		}
		_, _ = w.Write([]byte("hello barnacle"))
	}))
	t.Cleanup(srv.Close)
	col := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
		MatchKind: httpcheck.MatchSubstring, Match: "barnacle",
	})
	if col.Check() != "page" || col.Name() != "page" || col.Identity() != "127.0.0.1" {
		t.Fatalf("defaults name %q check %q identity %q", col.Name(), col.Check(), col.Identity())
	}
	if col.StoreKey() == "" {
		t.Fatal("empty store key")
	}
	got := mustCollect(t, col)
	if !got.Success || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 1 {
		t.Fatalf("substring = %+v", got)
	}
}

func TestHEADAndPOST(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			if len(body) != 0 {
				t.Errorf("post body %q", body)
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	head := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL, Method: http.MethodHead, Timeout: 2 * time.Second,
	})
	if got := mustCollect(t, head); !got.Success {
		t.Fatalf("HEAD = %+v", got)
	}
	post := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL, Method: http.MethodPost, Timeout: 2 * time.Second,
	})
	if got := mustCollect(t, post); !got.Success {
		t.Fatalf("POST = %+v", got)
	}
}

func TestDNSTraceOnHostname(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	col := mustCollector(t, httpcheck.Options{Name: "page", URL: url, Timeout: 2 * time.Second})
	got := mustCollect(t, col)
	if !got.Success {
		t.Fatalf("localhost collect = %+v", got)
	}
	values := sampleValues(t, got, col.Identity())
	if values[model.MetricHTTPDNS] < 0 || values[model.MetricHTTPConnect] < 0 {
		t.Fatalf("timings %+v", values)
	}
}

func TestTLSTrace(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	col := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL, Timeout: 2 * time.Second, SkipVerify: true,
		Clock: clock.NewFake(time.Now()),
	})
	got := mustCollect(t, col)
	values := sampleValues(t, got, "127.0.0.1")
	if !got.Success || values[model.MetricHTTPTLS] < 0 {
		t.Fatalf("tls = %+v", got)
	}
	if _, ok := values[model.MetricHTTPCertDays]; !ok {
		t.Fatalf("missing cert samples %+v", values)
	}
}

func TestRedirectLimits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	col := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL + "/loop", Timeout: 2 * time.Second, FollowRedirects: true,
	})
	got := mustCollect(t, col)
	if got.Problem == nil || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 0 {
		t.Fatalf("redirect loop = %+v", got)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tlsSrv.Close)
	scheme := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL, http.StatusFound)
	}))
	t.Cleanup(scheme.Close)
	crossed := mustCollector(t, httpcheck.Options{
		Name: "page", URL: scheme.URL, Timeout: 2 * time.Second, FollowRedirects: true, SkipVerify: true,
	})
	got = mustCollect(t, crossed)
	if sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] == 1 {
		t.Fatalf("scheme change followed: %+v", got)
	}
}

func TestBodyReadErrorAndCancel(t *testing.T) {
	col := mustCollector(t, httpcheck.Options{
		Name: "page", URL: "http://127.0.0.1/", Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       errBody{},
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	})
	got := mustCollect(t, col)
	if got.Problem == nil || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 0 {
		t.Fatalf("body error = %+v", got)
	}

	entered := make(chan struct{})
	block := mustCollector(t, httpcheck.Options{
		Name: "page", URL: "http://127.0.0.1/", Timeout: 2 * time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &blockBody{entered: entered, ctx: req.Context()},
				Header:     make(http.Header),
				Request:    req,
			}, nil
		}),
	})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := block.Collect(ctx)
		errCh <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("body read did not start")
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("body cancel %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during body read did not return")
	}
}

func TestCollectCancelAndBadURL(t *testing.T) {
	col := mustCollector(t, httpcheck.Options{Name: "page", URL: "http://127.0.0.1/", Timeout: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled collect %v", err)
	}

	bad := mustCollector(t, httpcheck.Options{Name: "page", URL: "http://127.0.0.1/\x00", Timeout: time.Second})
	got := mustCollect(t, bad)
	if got.Problem == nil {
		t.Fatalf("bad url succeeded: %+v", got)
	}
}

func TestCertNotYetValid(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{futureCert(t, now)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	col := mustCollector(t, httpcheck.Options{
		Name: "page", URL: srv.URL, Timeout: 2 * time.Second, SkipVerify: true, Clock: clock.NewFake(now),
	})
	got := mustCollect(t, col)
	values := sampleValues(t, got, "127.0.0.1")
	if values[model.MetricHTTPCertValid] != 0 {
		t.Fatalf("future cert treated as valid: %+v", values)
	}
}

func TestStoreKeyWithoutIdentity(t *testing.T) {
	col := mustCollector(t, httpcheck.Options{Name: "page", URL: "http://web.example/", Timeout: time.Second})
	if col.Identity() != "" || col.StoreKey() != "" {
		t.Fatalf("hostname identity %q key %q", col.Identity(), col.StoreKey())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (errBody) Close() error             { return nil }

type blockBody struct {
	entered chan struct{}
	ctx     context.Context
	once    bool
}

func (b *blockBody) Read([]byte) (int, error) {
	if !b.once {
		b.once = true
		close(b.entered)
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *blockBody) Close() error { return nil }

func futureCert(t *testing.T, now time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "page"},
		NotBefore:    now.Add(24 * time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
