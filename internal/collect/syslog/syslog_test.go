// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package syslog

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/recording"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestFakeDatagramDoesNotBind514(t *testing.T) {
	t.Run("a fake packet connection delivers one datagram and the test does not bind port 514", func(t *testing.T) {
		store := openStore(t)
		netw := fake.New()
		payload := []byte("<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8\n")
		netw.QueuePacket("udp", ":514", fake.Packet{Data: payload, From: mustUDP("192.0.2.20:514")})
		clk := clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC))
		rec := &Receiver{UDP: ":514", Store: store, Clock: clk, Net: netw}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		waitLog(t, store, "mymachine")
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		got := netw.Listened()
		if len(got) != 1 || got[0] != "udp :514" {
			t.Fatalf("listened %v", got)
		}
		logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) != 1 || logs[0].Facility != 4 || logs[0].Severity != 2 || !strings.Contains(logs[0].Message, "su root") {
			t.Fatalf("%+v", logs)
		}
	})
}

func TestTCPFraming(t *testing.T) {
	msg := "<14>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - integration-frame"
	t.Run("newline split across reads", func(t *testing.T) {
		body := msg + "\n" + msg + "-b\n"
		logs := recvTCP(t, []byte(body), 3)
		if len(logs) != 2 || logs[0].Message != "integration-frame" || logs[1].Message != "integration-frame-b" {
			t.Fatalf("%+v", logs)
		}
	})
	t.Run("octet counting split across reads", func(t *testing.T) {
		frame := msg
		body := []byte(strconv.Itoa(len(frame)) + " " + frame + strconv.Itoa(len(frame)+1) + " " + frame + "c")
		logs := recvTCP(t, body, 5)
		if len(logs) != 2 || logs[0].Message != "integration-frame" || logs[1].Message != "integration-framec" {
			t.Fatalf("%+v", logs)
		}
	})
	t.Run("malformed octet count", func(t *testing.T) {
		logs := recvTCP(t, []byte("99999999999 <13>nope\n"), 8)
		if len(logs) != 0 {
			t.Fatalf("%+v", logs)
		}
	})
	t.Run("oversized newline", func(t *testing.T) {
		big := append([]byte("<13>Oct 11 22:14:15 host "), bytes.Repeat([]byte("a"), 70*1024)...)
		big = append(big, '\n')
		logs := recvTCP(t, big, 1024)
		if len(logs) != 0 {
			t.Fatalf("stored %d", len(logs))
		}
	})
}

func TestRuleMatchNotifies(t *testing.T) {
	store := openStore(t)
	rules, err := alert.Compile([]alert.RuleSpec{{
		Name:     "disk",
		Severity: alert.Severity(3),
		Message:  "disk",
	}})
	if err != nil {
		t.Fatal(err)
	}
	note := &recording.Recording{}
	alerts := emit{store: store, note: note}
	netw := fake.New()
	netw.QueuePacket("udp", "127.0.0.1:0", fake.Packet{
		Data: []byte("<11>Oct 11 22:14:15 pi disk failed\n"),
		From: mustUDP("192.0.2.20:1"),
	})
	netw.QueuePacket("udp", "127.0.0.1:0", fake.Packet{
		Data: []byte("<14>Oct 11 22:14:15 pi disk warning\n"),
		From: mustUDP("192.0.2.20:1"),
	})
	rec := &Receiver{
		UDP:    "127.0.0.1:0",
		Store:  store,
		Clock:  clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:    netw,
		Rules:  rules,
		Alerts: alerts,
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) >= 2 && len(note.Alerts()) >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got := note.Alerts()
	if len(got) != 1 || got[0].Name != "disk" || got[0].State != model.StateCritical {
		t.Fatalf("alerts %+v", got)
	}
	logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 {
		t.Fatalf("logs %+v", logs)
	}
}

func TestSetRulesHotReload(t *testing.T) {
	store := openStore(t)
	note := &recording.Recording{}
	alerts := emit{store: store, note: note}
	payload := []byte("<11>Oct 11 22:14:15 pi disk failed\n")
	clk := clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	serveOnce := func(rec *Receiver, netw *fake.Network) {
		t.Helper()
		rec.Net = netw
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if rec.Rules == nil && len(logs) >= 1 {
				break
			}
			if rec.Rules != nil && len(note.Alerts()) >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
	first := fake.New()
	first.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: payload, From: mustUDP("192.0.2.20:1")})
	rec := &Receiver{UDP: "127.0.0.1:0", Store: store, Clock: clk, Alerts: alerts}
	serveOnce(rec, first)
	if len(note.Alerts()) != 0 {
		t.Fatalf("alert before rules: %+v", note.Alerts())
	}
	rules, err := alert.Compile([]alert.RuleSpec{{Name: "disk", Message: "disk"}})
	if err != nil {
		t.Fatal(err)
	}
	rec.SetRules(rules)
	second := fake.New()
	second.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: payload, From: mustUDP("192.0.2.20:1")})
	serveOnce(rec, second)
	got := note.Alerts()
	if len(got) != 1 || got[0].Name != "disk" {
		t.Fatalf("alerts after SetRules %+v", got)
	}
}

func TestRealUDP(t *testing.T) {
	store := openStore(t)
	clk := clock.NewFake(time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC))
	rec := &Receiver{UDP: "127.0.0.1:0", Store: store, Clock: clk, Net: listen.System{}}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	addr := rec.udp.LocalAddr().String()
	go func() { errCh <- rec.Serve(ctx) }()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("<13>1 2026-12-11T01:00:00Z ci-sender app - - - real-udp\n")); err != nil {
		t.Fatal(err)
	}
	waitLog(t, store, "ci-sender")
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func recvTCP(t *testing.T, data []byte, chunk int) []model.LogEvent {
	t.Helper()
	store := openStore(t)
	netw := fake.New()
	netw.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{Data: data, Chunk: chunk, Remote: mustUDP("192.0.2.30:9")})
	rec := &Receiver{
		TCP:   "127.0.0.1:0",
		Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   netw,
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = rec.Serve(ctx)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) > 0 {
			time.Sleep(50 * time.Millisecond)
			break
		}
		// Oversized and malformed frames store nothing. Give the reader a moment.
		if len(data) > 0 && time.Since(deadline.Add(-2*time.Second)) > 300*time.Millisecond {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop")
	}
	logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return logs
}

func openStore(t *testing.T) memStore {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return memStore{store}
}

type memStore struct {
	store interface {
		AppendLogs(context.Context, []model.LogEvent) error
		ListLogs(context.Context, time.Time, time.Time) ([]model.LogEvent, error)
		AppendAlerts(context.Context, []model.Alert) error
		Close() error
	}
}

func (m memStore) AppendLogs(ctx context.Context, events []model.LogEvent) error {
	return m.store.AppendLogs(ctx, events)
}
func (m memStore) ListLogs(ctx context.Context, start, end time.Time) ([]model.LogEvent, error) {
	return m.store.ListLogs(ctx, start, end)
}
func (m memStore) AppendAlerts(ctx context.Context, alerts []model.Alert) error {
	return m.store.AppendAlerts(ctx, alerts)
}
func (m memStore) Close() error { return m.store.Close() }

type emit struct {
	store memStore
	note  *recording.Recording
}

func (e emit) Alert(ctx context.Context, al model.Alert) error {
	if err := e.store.AppendAlerts(ctx, []model.Alert{al}); err != nil {
		return err
	}
	return e.note.Notify(ctx, al)
}

func waitLog(t *testing.T, store memStore, host string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range logs {
			if event.Host == host {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no log from %s", host)
}

func mustUDP(s string) *net.UDPAddr {
	addr, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		panic(err)
	}
	return addr
}
