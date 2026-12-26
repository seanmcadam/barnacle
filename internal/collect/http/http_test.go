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
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	httpcheck "github.com/seanmcadam/barnacle/internal/collect/http"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestStatusAndTrace(t *testing.T) {
	t.Run("http: status 200 against expected codes passes, and httptrace spans are recorded", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(srv.Close)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		rt := &http.Transport{DisableKeepAlives: true}
		col := mustCollector(t, httpcheck.Options{
			Name:      "page",
			URL:       srv.URL,
			Method:    http.MethodGet,
			Status:    []int{http.StatusOK, http.StatusNoContent},
			Timeout:   2 * time.Second,
			Transport: rt,
			Clock:     clock.NewFake(when),
		})
		got := mustCollect(t, col)
		if !got.Success || got.Problem != nil {
			t.Fatalf("result = %+v", got)
		}
		values := sampleValues(t, got, "127.0.0.1")
		if values[model.MetricHTTPOK] != 1 || values[model.MetricHTTPStatus] != 200 || values[model.MetricProbeFail] != 0 {
			t.Fatalf("samples = %+v", values)
		}
		for _, name := range []string{
			model.MetricHTTPTotal, model.MetricHTTPDNS, model.MetricHTTPConnect, model.MetricHTTPTLS, model.MetricHTTPTTFB,
		} {
			if _, ok := values[name]; !ok {
				t.Fatalf("missing %s in %+v", name, values)
			}
		}
		if values[model.MetricHTTPTotal] <= 0 || values[model.MetricHTTPTTFB] <= 0 || values[model.MetricHTTPConnect] < 0 {
			t.Fatalf("timings = %+v", values)
		}
		if values[model.MetricHTTPTotal] < values[model.MetricHTTPTTFB] {
			t.Fatalf("total before ttfb: %+v", values)
		}
		if got.Samples[0].Time != when {
			t.Fatalf("time = %s", got.Samples[0].Time)
		}
	})
}

func TestContentRegex(t *testing.T) {
	t.Run("http: a content regex miss fails", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("hello"))
		}))
		t.Cleanup(srv.Close)
		miss := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
			MatchKind: httpcheck.MatchRegex, Match: "barnacle",
			Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
		})
		got := mustCollect(t, miss)
		values := sampleValues(t, got, miss.Identity())
		if values[model.MetricHTTPOK] != 0 || values[model.MetricProbeFail] != 1 || got.Problem != nil {
			t.Fatalf("miss = %+v", got)
		}
		store, alerts := poll(t, miss, []collect.Metric{{
			Series:    model.MetricProbeFail,
			Labels:    httpcheck.CheckLabels(miss.Identity(), miss.Check()),
			Name:      alert.NameCheck,
			Threshold: alert.Threshold{Warn: 1, Critical: 1},
		}}, 3)
		if len(alerts) != 1 || alerts[0].Name != alert.NameCheck || alerts[0].State != model.StateCritical || alerts[0].Message != "check failed" {
			t.Fatalf("alerts = %+v", alerts)
		}
		outages, err := store.ListOutages(context.Background(), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 0 {
			t.Fatalf("outages = %+v", outages)
		}

		hit := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
			MatchKind: httpcheck.MatchRegex, Match: "hello",
		})
		got = mustCollect(t, hit)
		if !got.Success || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 1 {
			t.Fatalf("hit = %+v", got)
		}
	})
}

func TestRedirects(t *testing.T) {
	t.Run("http: redirects are followed only when the check asks", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/done", http.StatusFound)
		})
		mux.HandleFunc("/done", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("done"))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		stopped := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL + "/go", Timeout: 2 * time.Second,
			Status: []int{http.StatusOK},
		})
		got := mustCollect(t, stopped)
		stoppedValues := sampleValues(t, got, "127.0.0.1")
		if stoppedValues[model.MetricHTTPStatus] != http.StatusFound || stoppedValues[model.MetricHTTPOK] != 0 {
			t.Fatalf("not followed = %+v", got)
		}
		followed := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL + "/go", Timeout: 2 * time.Second,
			Status: []int{http.StatusOK}, FollowRedirects: true,
			MatchKind: httpcheck.MatchSubstring, Match: "done",
		})
		got = mustCollect(t, followed)
		values := sampleValues(t, got, "127.0.0.1")
		if !got.Success || values[model.MetricHTTPStatus] != http.StatusOK || values[model.MetricHTTPOK] != 1 {
			t.Fatalf("followed = %+v", got)
		}
	})
}

func TestCertificateAlert(t *testing.T) {
	t.Run("http: certificate days remaining at or under N fires an alert", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{mustCert(t, now, now.Add(7*24*time.Hour))}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		col := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
			SkipVerify: true, Clock: clock.NewFake(now),
		})
		got := mustCollect(t, col)
		values := sampleValues(t, got, "127.0.0.1")
		if !got.Success || values[model.MetricHTTPCertDays] != 7 || values[model.MetricHTTPCertValid] != 1 {
			t.Fatalf("cert = %+v success %v problem %v", values, got.Success, got.Problem)
		}
		_, alerts := poll(t, col, []collect.Metric{{
			Series:    model.MetricHTTPCertDays,
			Labels:    httpcheck.CheckLabels("127.0.0.1", "page"),
			Name:      alert.NameCertExpiry,
			Threshold: alert.Threshold{Warn: 30, Critical: 7, Below: true},
		}}, 3)
		if len(alerts) != 1 || alerts[0].Name != alert.NameCertExpiry || alerts[0].State != model.StateCritical {
			t.Fatalf("alerts = %+v", alerts)
		}
		if alerts[0].Message != "certificate 7.0 days remaining" {
			t.Fatalf("message = %q", alerts[0].Message)
		}
	})
}

func TestResolveFailureStoresProbeFail(t *testing.T) {
	t.Run("http: a URL host that does not resolve stores probe_fail and a check alert", func(t *testing.T) {
		when := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		col := mustCollector(t, httpcheck.Options{
			Name: "page", Check: "page", URL: "http://invalid host/", Timeout: time.Second,
			Liveness: false, Clock: clock.NewFake(when),
		})
		got := mustCollect(t, col)
		if !got.Success || got.Problem == nil {
			t.Fatalf("resolve miss = %+v", got)
		}
		fail := -1.0
		for _, sample := range got.Samples {
			if sample.Series.Name == model.MetricProbeFail {
				fail = sample.Value
			}
		}
		if fail != 1 {
			t.Fatalf("probe_fail = %v samples=%+v", fail, got.Samples)
		}

		live := mustCollector(t, httpcheck.Options{
			Name: "live-page", URL: "http://invalid host/", Timeout: time.Second,
			Liveness: true, Clock: clock.NewFake(when),
		})
		miss := mustCollect(t, live)
		if miss.Success || miss.Problem == nil {
			t.Fatalf("liveness resolve miss = %+v", miss)
		}
		liveFail := -1.0
		for _, sample := range miss.Samples {
			if sample.Series.Name == model.MetricProbeFail {
				liveFail = sample.Value
			}
		}
		if liveFail != 1 {
			t.Fatalf("liveness probe_fail = %v samples=%+v", liveFail, miss.Samples)
		}

		_, alerts := poll(t, col, []collect.Metric{{
			Series:    model.MetricProbeFail,
			Labels:    []model.Label{{Name: model.LabelCheck, Value: "page"}},
			Name:      alert.NameCheck,
			Threshold: alert.Threshold{Warn: 1, Critical: 1},
		}}, 1)
		if len(alerts) != 1 || alerts[0].Name != alert.NameCheck || alerts[0].State != model.StateCritical {
			t.Fatalf("alerts = %+v", alerts)
		}
	})
}

func TestSkipVerify(t *testing.T) {
	t.Run("http: skip-verify reaches a self-signed fake transport", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		okCol := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second, SkipVerify: true,
		})
		got := mustCollect(t, okCol)
		if !got.Success || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 1 {
			t.Fatalf("skip verify = %+v", got)
		}
		rejected := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
		})
		got = mustCollect(t, rejected)
		if !got.Success || got.Problem == nil || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 0 {
			t.Fatalf("verified self-signed = %+v", got)
		}
	})
}

func TestLiveness(t *testing.T) {
	t.Run("http: a failing liveness check is passed to updown as a failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(srv.Close)
		col := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second, Liveness: true,
			Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
		})
		got := mustCollect(t, col)
		if got.Success || sampleValues(t, got, "127.0.0.1")[model.MetricProbeFail] != 1 {
			t.Fatalf("liveness result = %+v", got)
		}
		store, alerts := poll(t, col, nil, 1)
		outages, err := store.ListOutages(context.Background(), model.CheckTarget("127.0.0.1", "page"))
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || !outages[0].End.IsZero() {
			t.Fatalf("outages = %+v", outages)
		}
		if len(alerts) != 1 || alerts[0].Name != "updown" || alerts[0].State != model.StateCritical {
			t.Fatalf("alerts = %+v", alerts)
		}
		quiet := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
		})
		got = mustCollect(t, quiet)
		if !got.Success || sampleValues(t, got, "127.0.0.1")[model.MetricHTTPOK] != 0 {
			t.Fatalf("non-liveness = %+v", got)
		}
	})
}

func TestTwoHTTPChecksOnOneIPKeepSeparateSeries(t *testing.T) {
	t.Run("http: two checks on one IP write separate series so a pass cannot hide a fail", func(t *testing.T) {
		pass := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		t.Cleanup(pass.Close)
		fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(fail.Close)

		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		okCol := mustCollector(t, httpcheck.Options{
			Name: "admin", URL: pass.URL, Timeout: 2 * time.Second, Clock: clock.NewFake(when),
		})
		badCol := mustCollector(t, httpcheck.Options{
			Name: "docs", URL: fail.URL, Timeout: 2 * time.Second, Clock: clock.NewFake(when),
		})
		if okCol.Identity() != badCol.Identity() {
			t.Fatalf("identities %q and %q, want the same IP", okCol.Identity(), badCol.Identity())
		}

		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		sched, err := collect.New(collect.Options{
			Store:      store,
			Notifier:   null.Notifier{},
			Clock:      clock.NewFake(when),
			Interval:   time.Second,
			Collectors: []collect.Collector{okCol, badCol},
			Policies: map[string]collect.Policy{
				okCol.Name():  {DownAfter: 1, UpAfter: 1},
				badCol.Name(): {DownAfter: 1, UpAfter: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}

		series, err := store.ListSeries(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var oks []model.Series
		for _, item := range series {
			if item.Name == model.MetricHTTPOK {
				oks = append(oks, item)
			}
		}
		if len(oks) != 2 {
			t.Fatalf("http_ok series = %d, want 2 separate checks: %+v", len(oks), oks)
		}
		got := map[string]float64{}
		for _, item := range oks {
			sample, found, err := store.LatestSample(context.Background(), item, time.Time{})
			if err != nil || !found {
				t.Fatalf("latest %v: ok=%v err=%v", item, found, err)
			}
			got[labelValue(item.Labels, model.LabelCheck)] = sample.Value
		}
		if got["admin"] != 1 || got["docs"] != 0 {
			t.Fatalf("http_ok by check = %+v, want admin=1 docs=0", got)
		}

		rev, err := collect.New(collect.Options{
			Store:      store,
			Notifier:   null.Notifier{},
			Clock:      clock.NewFake(when),
			Interval:   time.Second,
			Collectors: []collect.Collector{badCol, okCol},
			Policies: map[string]collect.Policy{
				okCol.Name():  {DownAfter: 1, UpAfter: 1},
				badCol.Name(): {DownAfter: 1, UpAfter: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := rev.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		sample, found, err := store.LatestSample(context.Background(), model.Series{
			Name:   model.MetricHTTPOK,
			Labels: httpcheck.CheckLabels("127.0.0.1", "docs"),
		}, time.Time{})
		if err != nil || !found || sample.Value != 0 {
			t.Fatalf("docs after reverse order = %+v ok=%v err=%v", sample, found, err)
		}
	})
}

func TestCheckOutagesAndAlertsStaySeparate(t *testing.T) {
	t.Run("http: outages and alerts stay per check", func(t *testing.T) {
		fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(fail.Close)
		pass := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(pass.Close)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		bad := mustCollector(t, httpcheck.Options{
			Name: "docs", URL: fail.URL, Timeout: 2 * time.Second, Liveness: true, Clock: clock.NewFake(when),
		})
		ok := mustCollector(t, httpcheck.Options{
			Name: "admin", URL: pass.URL, Timeout: 2 * time.Second, Liveness: true, Clock: clock.NewFake(when),
		})
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		sched, err := collect.New(collect.Options{
			Store: store, Notifier: null.Notifier{}, Clock: clock.NewFake(when), Interval: time.Second,
			Collectors: []collect.Collector{bad, ok},
			Policies: map[string]collect.Policy{
				bad.Name(): {DownAfter: 1, UpAfter: 1},
				ok.Name():  {DownAfter: 1, UpAfter: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		docsOut, err := store.ListOutages(context.Background(), model.CheckTarget("127.0.0.1", "docs"))
		if err != nil {
			t.Fatal(err)
		}
		adminOut, err := store.ListOutages(context.Background(), model.CheckTarget("127.0.0.1", "admin"))
		if err != nil {
			t.Fatal(err)
		}
		device, err := store.ListOutages(context.Background(), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(docsOut) != 1 || !docsOut[0].End.IsZero() {
			t.Fatalf("docs outages %+v", docsOut)
		}
		if len(adminOut) != 0 {
			t.Fatalf("admin outages %+v", adminOut)
		}
		if len(device) != 0 {
			t.Fatalf("device outages %+v", device)
		}
		alerts, err := store.QueryAlerts(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || alerts[0].Target != model.CheckTarget("127.0.0.1", "docs") {
			t.Fatalf("alerts %+v", alerts)
		}
	})
}

func TestSlow(t *testing.T) {
	t.Run("http: total time above the slow threshold fires", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(40 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		col := mustCollector(t, httpcheck.Options{
			Name: "page", URL: srv.URL, Timeout: 2 * time.Second,
		})
		_, alerts := poll(t, col, []collect.Metric{{
			Series:    model.MetricHTTPTotal,
			Labels:    httpcheck.CheckLabels("127.0.0.1", "page"),
			Name:      alert.NameSlow,
			Threshold: alert.Threshold{Warn: 5, Critical: 15},
		}}, 3)
		if len(alerts) != 1 || alerts[0].Name != alert.NameSlow || alerts[0].State != model.StateCritical {
			t.Fatalf("alerts = %+v", alerts)
		}
		var total float64
		if _, err := fmt.Sscanf(alerts[0].Message, "response %f ms", &total); err != nil || total < 15 {
			t.Fatalf("message = %q", alerts[0].Message)
		}
	})
}

type lateDial struct {
	started chan struct{}
	done    chan struct{}
}

func (d lateDial) RoundTrip(req *http.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(req.Context())
	if trace != nil && trace.ConnectStart != nil {
		trace.ConnectStart("tcp", req.URL.Host)
	}
	close(d.started)
	<-req.Context().Done()
	go func() {
		defer close(d.done)
		if trace != nil && trace.ConnectDone != nil {
			trace.ConnectDone("tcp", req.URL.Host, req.Context().Err())
		}
	}()
	return nil, req.Context().Err()
}

func TestCollectCancelDuringDial(t *testing.T) {
	t.Run("http: timeout during dial does not race the timing snapshot", func(t *testing.T) {
		for i := 0; i < 40; i++ {
			started := make(chan struct{})
			finished := make(chan struct{})
			col := mustCollector(t, httpcheck.Options{
				Name: "page", URL: "http://127.0.0.1/", Timeout: 20 * time.Millisecond, Transport: lateDial{started: started, done: finished},
			})
			done := make(chan collect.Result, 1)
			go func() {
				got, err := col.Collect(context.Background())
				if err != nil {
					t.Errorf("collect: %v", err)
				}
				done <- got
			}()
			<-started
			got := <-done
			<-finished
			if got.Problem == nil {
				t.Fatalf("timed out dial succeeded: %+v", got)
			}
		}
	})
}

func mustCollector(t *testing.T, opt httpcheck.Options) *httpcheck.Collector {
	t.Helper()
	col, err := httpcheck.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func mustCollect(t *testing.T, col *httpcheck.Collector) collect.Result {
	t.Helper()
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func labelValue(labels []model.Label, name string) string {
	for _, label := range labels {
		if label.Name == name {
			return label.Value
		}
	}
	return ""
}

func sampleValues(t *testing.T, res collect.Result, target string) map[string]float64 {
	t.Helper()
	got := make(map[string]float64, len(res.Samples))
	for _, sample := range res.Samples {
		got[sample.Series.Name] = sample.Value
		if labelValue(sample.Series.Labels, model.LabelTarget) != target {
			t.Fatalf("labels = %+v", sample.Series.Labels)
		}
		if labelValue(sample.Series.Labels, model.LabelCheck) == "" {
			t.Fatalf("missing check label %+v", sample.Series.Labels)
		}
		if math.IsNaN(sample.Value) || math.IsInf(sample.Value, 0) {
			t.Fatalf("sample %s = %v", sample.Series.Name, sample.Value)
		}
	}
	return got
}

func poll(t *testing.T, col collect.Collector, metrics []collect.Metric, downAfter int) (storage.Store, []model.Alert) {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sched, err := collect.New(collect.Options{
		Store:      store,
		Notifier:   null.Notifier{},
		Clock:      clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
		Interval:   time.Second,
		Collectors: []collect.Collector{col},
		Policies: map[string]collect.Policy{
			col.Name(): {DownAfter: downAfter, UpAfter: 1, Metrics: metrics},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	alerts, err := store.QueryAlerts(context.Background(), time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return store, alerts
}

func mustCert(t *testing.T, now, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "page"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
