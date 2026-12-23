// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package http checks one URL (requirements 5.3, 6.4, and 7.5).
//
// The round trip sits behind http.RoundTripper. A nil Transport builds an
// http.Transport whose TLS verification can be skipped for a self-signed
// device. Timings come from net/http/httptrace: DNS, connect, TLS, time to
// first byte, and the total, including the body read a content match needs.
// A phase that did not run is stored as 0 so the series still exists.
// Certificate days and validity come from the leaf certificate. Days are
// measured from Clock, which is also the sample timestamp. The trace spans
// themselves use the wall clock, because a fake clock does not move while
// the request is in flight.
//
// The check passes when the status is one of the expected codes and the
// optional content match hits. When Liveness is set, a failure is the
// up/down result. Otherwise Success stays true and probe_fail is what the
// scheduler alerts on. Redirects are followed only when the check asks.
package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
)

// CheckLabels are the series labels for one HTTP check: the canonical
// IP and the stable check identity.
func CheckLabels(target, check string) []model.Label {
	return []model.Label{
		{Name: model.LabelTarget, Value: target},
		{Name: model.LabelCheck, Value: check},
	}
}

const (
	// MatchSubstring passes when the body contains the expression.
	MatchSubstring = "substring"
	// MatchRegex passes when the body matches a RE2 expression.
	MatchRegex = "regex"

	maxBody = 1 << 20
)

// Options configures a Collector. A nil Clock uses the host clock.
// A nil Transport uses a private http.Transport. SkipVerify applies only
// to that private transport; an injected Transport keeps its own TLS config.
type Options struct {
	Name            string
	Check           string
	URL             string
	Method          string
	Status          []int
	Timeout         time.Duration
	FollowRedirects bool
	MatchKind       string
	Match           string
	SkipVerify      bool
	Liveness        bool
	Transport       http.RoundTripper
	Clock           clock.Clock
}

// Collector polls one URL.
type Collector struct {
	name      string
	check     string
	identity  string
	url       string
	method    string
	status    []int
	timeout   time.Duration
	follow    bool
	matchKind string
	match     string
	matchRe   *regexp.Regexp
	live      bool
	transport http.RoundTripper
	clock     clock.Clock
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector. Name and URL are required.
// Check is the series label; empty uses Name.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" || opt.URL == "" {
		return nil, errors.New("http: name and url are required")
	}
	check := strings.TrimSpace(opt.Check)
	if check == "" {
		check = opt.Name
	}
	name := opt.Name
	method := opt.Method
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return nil, errors.New("http: method must be GET, HEAD, or POST")
	}
	status := append([]int(nil), opt.Status...)
	if len(status) == 0 {
		status = []int{http.StatusOK}
	}
	if opt.Timeout <= 0 {
		return nil, errors.New("http: timeout must be positive")
	}
	if method == http.MethodHead && opt.Match != "" {
		return nil, errors.New("http: HEAD has no body to match")
	}
	var re *regexp.Regexp
	switch opt.MatchKind {
	case "":
		if opt.Match != "" {
			return nil, errors.New("http: match requires a kind")
		}
	case MatchSubstring:
		if opt.Match == "" {
			return nil, errors.New("http: empty substring")
		}
	case MatchRegex:
		compiled, err := regexp.Compile(opt.Match)
		if err != nil {
			return nil, errors.New("http: content regex")
		}
		re = compiled
	default:
		return nil, errors.New("http: match kind must be substring or regex")
	}
	transport := opt.Transport
	if transport == nil {
		transport = newTransport(opt.Timeout, opt.SkipVerify)
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	return &Collector{
		name:      name,
		check:     check,
		identity:  collect.LiteralIdentity(collect.URLIdentity(opt.URL)),
		url:       opt.URL,
		method:    method,
		status:    status,
		timeout:   opt.Timeout,
		follow:    opt.FollowRedirects,
		matchKind: opt.MatchKind,
		match:     opt.Match,
		matchRe:   re,
		live:      opt.Liveness,
		transport: transport,
		clock:     clk,
	}, nil
}

// Name is the check name. It is the scheduler target and the bingo tile.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP of the URL host.
func (c *Collector) Identity() string { return c.identity }

// Check is the stable series label for this HTTP check.
func (c *Collector) Check() string { return c.check }

// StoreKey is the outage and alert identity of this check.
func (c *Collector) StoreKey() string {
	if c.identity == "" || c.check == "" {
		return c.identity
	}
	return model.CheckTarget(c.identity, c.check)
}

// Collect requests the URL once.
// A cancelled parent context is returned and nothing is stored. A timeout,
// a status miss, or a content miss is stored as a failed check.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	if id, err := collect.ResolveIdentity(ctx, collect.URLIdentity(c.url), nil); err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return collect.Result{Success: !c.live, Problem: err}, nil
	} else {
		c.identity = id
	}
	now := c.clock.Now()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var body io.Reader
	if c.method == http.MethodPost {
		body = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, c.method, c.url, body)
	if err != nil {
		return c.failed(now, spanTimes{}, 0, nil, err), nil
	}
	req.Header.Set("User-Agent", "Barnacle")
	sp := traceOf(req)
	client := &http.Client{Transport: c.transport, Timeout: c.timeout, CheckRedirect: c.redirect}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return collect.Result{}, context.Canceled
		}
		return c.failed(now, sp.snapshot(), 0, nil, err), nil
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	snap := sp.snapshot()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return collect.Result{}, context.Canceled
		}
		return c.failed(now, snap, resp.StatusCode, leaf(resp), err), nil
	}
	ok := statusOK(resp.StatusCode, c.status) && c.bodyOK(payload)
	return c.finish(now, snap, resp.StatusCode, leaf(resp), ok, nil), nil
}

func (c *Collector) redirect(req *http.Request, via []*http.Request) error {
	if !c.follow {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("http: stopped after 10 redirects")
	}
	if len(via) == 0 {
		return nil
	}
	orig := via[0].URL
	if orig == nil || req.URL == nil {
		return errors.New("http: redirect missing url")
	}
	if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Hostname(), orig.Hostname()) {
		return fmt.Errorf("http: redirect to %s is not the same host", req.URL.Host)
	}
	return nil
}

func (c *Collector) bodyOK(body []byte) bool {
	switch c.matchKind {
	case "":
		return true
	case MatchSubstring:
		return strings.Contains(string(body), c.match)
	case MatchRegex:
		return c.matchRe.Match(body)
	default:
		return false
	}
}

func (c *Collector) failed(now time.Time, snap spanTimes, status int, cert *x509.Certificate, err error) collect.Result {
	return c.finish(now, snap, status, cert, false, err)
}

func (c *Collector) finish(now time.Time, snap spanTimes, status int, cert *x509.Certificate, ok bool, problem error) collect.Result {
	pass := 0.0
	fail := 1.0
	if ok {
		pass = 1
		fail = 0
	}
	samples := []model.Sample{
		c.sample(model.MetricHTTPTotal, nil, now, millis(snap.total)),
		c.sample(model.MetricHTTPDNS, nil, now, millis(snap.dns)),
		c.sample(model.MetricHTTPConnect, nil, now, millis(snap.connect)),
		c.sample(model.MetricHTTPTLS, nil, now, millis(snap.tls)),
		c.sample(model.MetricHTTPTTFB, nil, now, millis(snap.ttfb)),
		c.sample(model.MetricHTTPStatus, nil, now, float64(status)),
		c.sample(model.MetricHTTPOK, nil, now, pass),
		c.sample(model.MetricProbeFail, nil, now, fail),
	}
	if cert != nil {
		days := cert.NotAfter.Sub(now).Seconds() / 86400
		valid := 0.0
		if !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) {
			valid = 1
		}
		samples = append(samples,
			c.sample(model.MetricHTTPCertDays, nil, now, days),
			c.sample(model.MetricHTTPCertValid, nil, now, valid),
		)
	}
	success := true
	if c.live {
		success = ok
	}
	return collect.Result{Samples: samples, Success: success, Problem: problem}
}

func (c *Collector) sample(name string, extra []model.Label, now time.Time, value float64) model.Sample {
	labels := CheckLabels(c.identity, c.check)
	labels = append(labels, extra...)
	return model.Sample{Series: model.Series{Name: name, Labels: labels}, Time: now, Value: value}
}

func statusOK(code int, want []int) bool {
	for _, candidate := range want {
		if code == candidate {
			return true
		}
	}
	return false
}

func leaf(resp *http.Response) *x509.Certificate {
	if resp == nil || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return nil
	}
	return resp.TLS.PeerCertificates[0]
}

func millis(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(d) / float64(time.Millisecond)
}

type span struct {
	mu           sync.Mutex
	start        time.Time
	dnsStart     time.Time
	connectStart time.Time
	tlsStart     time.Time
	dnsSeen      bool
	connectSeen  bool
	tlsSeen      bool
	dns          time.Duration
	connect      time.Duration
	tls          time.Duration
	ttfb         time.Duration
}

// spanTimes is one locked copy of the trace timings. Collect reads this
// after the request ends so a late callback cannot change the result.
type spanTimes struct {
	dns     time.Duration
	connect time.Duration
	tls     time.Duration
	ttfb    time.Duration
	total   time.Duration
}

func (sp *span) snapshot() spanTimes {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return spanTimes{
		dns:     sp.dns,
		connect: sp.connect,
		tls:     sp.tls,
		ttfb:    sp.ttfb,
		total:   time.Since(sp.start),
	}
}

func traceOf(req *http.Request) *span {
	sp := &span{start: time.Now()}
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			if sp.dnsStart.IsZero() {
				sp.dnsStart = time.Now()
			}
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			if !sp.dnsStart.IsZero() && !sp.dnsSeen {
				sp.dns = time.Since(sp.dnsStart)
				sp.dnsSeen = true
			}
		},
		ConnectStart: func(network, addr string) {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			if sp.connectStart.IsZero() {
				sp.connectStart = time.Now()
			}
		},
		ConnectDone: func(network, addr string, err error) {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			if !sp.connectStart.IsZero() && !sp.connectSeen {
				sp.connect = time.Since(sp.connectStart)
				sp.connectSeen = true
			}
		},
		TLSHandshakeStart: func() {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			if sp.tlsStart.IsZero() {
				sp.tlsStart = time.Now()
			}
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			if !sp.tlsStart.IsZero() && !sp.tlsSeen {
				sp.tls = time.Since(sp.tlsStart)
				sp.tlsSeen = true
			}
		},
		GotFirstResponseByte: func() {
			sp.mu.Lock()
			defer sp.mu.Unlock()
			sp.ttfb = time.Since(sp.start)
		},
	}
	*req = *req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	return sp
}

func newTransport(timeout time.Duration, skipVerify bool) *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: skipVerify,
		},
	}
}
