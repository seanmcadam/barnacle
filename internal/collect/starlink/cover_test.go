// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
	"github.com/seanmcadam/barnacle/internal/collect/starlink/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestNewRejectsAndDefaults(t *testing.T) {
	if _, err := starlink.New(starlink.Options{}); err == nil {
		t.Fatal("missing name accepted")
	}
	col, err := starlink.New(starlink.Options{Name: "dish", Address: "192.168.100.1:9200"})
	if err != nil {
		t.Fatal(err)
	}
	if col.Address() != "192.168.100.1:9200" {
		t.Fatalf("address %q", col.Address())
	}
}

func TestCollectCancelIdentityAndDial(t *testing.T) {
	col, err := starlink.New(starlink.Options{Name: "dish", Address: "192.168.100.1:9200"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled collect %v", err)
	}

	bad, err := starlink.New(starlink.Options{
		Name: "dish", Address: "invalid host", Clock: clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := bad.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("identity miss = %+v", got)
	}

	src, err := starlink.New(starlink.Options{
		Name: "dish", Address: "127.0.0.1:1", SourceIP: "not-an-ip",
		Clock: clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = src.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("bad source ip = %+v", got)
	}

	down, err := starlink.New(starlink.Options{
		Name: "dish", Address: "127.0.0.1:1", Timeout: 200 * time.Millisecond,
		Clock: clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = down.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("dial miss = %+v", got)
	}
}

func TestCollectNoDishPayloadAndSkipInterval(t *testing.T) {
	srv := &fake.Server{EmptyStatus: true, EmptyHistory: true, EmptyMap: true}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	clk := clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC))
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: addr, Clock: clk,
		StatusInterval: time.Hour, HistoryInterval: time.Hour, MapInterval: time.Hour,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("missing status = %+v", got)
	}

	srv.EmptyStatus = false
	srv.EmptyHistory = false
	srv.EmptyMap = false
	srv.Status = &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}}
	srv.History = &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}}
	srv.Map = &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}}
	ok, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ok.Success {
		t.Fatalf("status collect = %+v", ok)
	}
	skip, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !skip.Success || len(skip.Samples) != 0 {
		t.Fatalf("skipped interval = %+v", skip)
	}
}

func TestCollectHistoryAndMapProblems(t *testing.T) {
	srv := &fake.Server{
		Status:       &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		EmptyHistory: true,
		EmptyMap:     true,
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: addr, Clock: clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)),
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Problem == nil {
		t.Fatalf("missing history/map = %+v", got)
	}
}

func TestStatusOptionalFieldsAndAlerts(t *testing.T) {
	srv := &fake.Server{
		Status: &devicepb.DishGetStatusResponse{
			State:               devicepb.DishState_UNKNOWN,
			SoftwareUpdateState: devicepb.SoftwareUpdateState_SOFTWARE_UPDATE_STATE_UNKNOWN,
			AlignmentStats:      &devicepb.AlignmentStats{BoresightAzimuthDeg: 11, BoresightElevationDeg: 61, TiltAngleDeg: 2},
			SoftwareUpdateStats: &devicepb.SoftwareUpdateStats{
				SoftwareUpdateState:  devicepb.SoftwareUpdateState_FETCHING,
				UpdateRequiresReboot: true,
			},
			Alerts: &devicepb.DishAlerts{ThermalThrottle: true},
			Outage: &devicepb.DishOutage{Cause: devicepb.DishOutage_OBSTRUCTED},
		},
		History:  &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}, Outages: []*devicepb.DishOutage{nil}},
		Map:      &devicepb.DishGetObstructionMapResponse{NumRows: 0, NumCols: 0},
		Info:     &devicepb.DeviceInfo{Id: "ut2", HardwareVersion: "rev4", SoftwareVersion: "fw2", CountryCode: "CA", BoardRev: 9},
		Location: &devicepb.GetLocationResponse{},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	clk := clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC))
	col, err := starlink.New(starlink.Options{Name: "dish", Address: addr, Clock: clk, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	first, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !first.Success {
		t.Fatalf("first = %+v", first)
	}
	var info starlink.Info
	for _, blob := range first.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.ID != "ut2" || info.Location != "disabled" || info.State != "OBSTRUCTED" {
		t.Fatalf("info = %+v", info)
	}
	if len(first.Alerts) != 1 || first.Alerts[0].Name != "thermal_throttle" {
		t.Fatalf("alerts = %+v", first.Alerts)
	}

	srv.Status.Alerts = &devicepb.DishAlerts{}
	clk.Advance(time.Hour)
	second, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Alerts) != 1 || second.Alerts[0].State != model.StateRecovered {
		t.Fatalf("recovery = %+v", second.Alerts)
	}
}

func TestReadDishStatusAgainstFake(t *testing.T) {
	srv := &fake.Server{
		Status: &devicepb.DishGetStatusResponse{
			DeviceInfo:       &devicepb.DeviceInfo{HardwareVersion: "rev3", SoftwareVersion: "fw"},
			DeviceState:      &devicepb.DeviceState{UptimeS: 9},
			ObstructionStats: &devicepb.DishObstructionStats{CurrentlyObstructed: true, FractionObstructed: 0.2},
			PopPingLatencyMs: 15,
			PopPingDropRate:  0.1,
		},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := starlink.ReadDishStatus(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	if got.HardwareVersion != "rev3" || got.UptimeS != 9 || !got.CurrentlyObstructed {
		t.Fatalf("status = %+v", got)
	}

	empty := &fake.Server{EmptyStatus: true}
	emptyAddr, emptyGS, _, err := fake.Start("127.0.0.1:0", empty)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(emptyGS.Stop)
	if _, err := starlink.ReadDishStatus(ctx, emptyAddr); err == nil {
		t.Fatal("missing dish status accepted")
	}

	canceled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := starlink.ReadDishStatus(canceled, addr); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled status %v", err)
	}

	expired, done := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer done()
	if _, err := starlink.ReadDishStatus(expired, addr); !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("expired status %v", err)
	}

	short, finish := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer finish()
	if _, err := starlink.ReadDishStatus(short, "127.0.0.1:1"); err == nil {
		t.Fatal("unreachable dish succeeded")
	}
}

func TestRenderMapPNGEdges(t *testing.T) {
	if _, err := starlink.RenderMapPNG([]byte("not-json")); err == nil {
		t.Fatal("bad json accepted")
	}
	png, err := starlink.RenderMapPNG([]byte(`{"rows":0,"cols":0,"snr":[20]}`))
	if err != nil || len(png) < 8 {
		t.Fatalf("empty map png %v len %d", err, len(png))
	}
	png, err = starlink.RenderMapPNG([]byte(`{"rows":1,"cols":2,"snr":[-1,20]}`))
	if err != nil || len(png) < 8 {
		t.Fatalf("snr map png %v len %d", err, len(png))
	}
}

func TestDishStateFallbacks(t *testing.T) {
	srv := &fake.Server{
		Status:  &devicepb.DishGetStatusResponse{State: devicepb.DishState_UNKNOWN},
		History: &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:     &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	col, err := starlink.New(starlink.Options{Name: "dish", Address: addr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var info starlink.Info
	for _, blob := range got.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.State != "CONNECTED" {
		t.Fatalf("state %q", info.State)
	}

	srv.Status = &devicepb.DishGetStatusResponse{
		State:  devicepb.DishState_UNKNOWN,
		Outage: &devicepb.DishOutage{Cause: devicepb.DishOutage_UNKNOWN},
	}
	col2, err := starlink.New(starlink.Options{Name: "dish", Address: addr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err = col2.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range got.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.State != "UNKNOWN" {
		t.Fatalf("unknown outage state %q", info.State)
	}
}

func TestLocationStatusPermissionDenied(t *testing.T) {
	srv := &fake.Server{
		Status:   &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:  &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:      &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		Location: &devicepb.GetLocationResponse{},
	}
	_ = status.Error(codes.PermissionDenied, "unused")
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	col, err := starlink.New(starlink.Options{Name: "dish", Address: addr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var info starlink.Info
	for _, blob := range got.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.Location != "disabled" {
		t.Fatalf("location %q", info.Location)
	}
}
