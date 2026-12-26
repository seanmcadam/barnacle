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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
	"github.com/seanmcadam/barnacle/internal/collect/starlink/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDefaultAddress(t *testing.T) {
	col, err := starlink.New(starlink.Options{Name: "dish"})
	if err != nil {
		t.Fatal(err)
	}
	if col.Address() != config.DefaultStarlinkAddress {
		t.Fatalf("address = %q", col.Address())
	}
	if col.Name() != "dish" || col.Identity() != "192.168.100.1" {
		t.Fatalf("name %q identity %q", col.Name(), col.Identity())
	}
}

func TestReadDishStatusRejectsEmptyAddress(t *testing.T) {
	if _, err := starlink.ReadDishStatus(context.Background(), ""); err == nil {
		t.Fatal("empty address accepted")
	}
}

func TestCollectAgainstFake(t *testing.T) {
	srv := &fake.Server{
		Status: &devicepb.DishGetStatusResponse{
			DeviceInfo: &devicepb.DeviceInfo{
				Id: "ut1", HardwareVersion: "rev3", SoftwareVersion: "2026.12.0", CountryCode: "US", BoardRev: 4,
			},
			DeviceState:           &devicepb.DeviceState{UptimeS: 99},
			PopPingLatencyMs:      32,
			PopPingDropRate:       0.01,
			DownlinkThroughputBps: 1000,
			UplinkThroughputBps:   200,
			BoresightAzimuthDeg:   10,
			BoresightElevationDeg: 60,
			EthSpeedMbps:          1000,
			IsSnrAboveNoiseFloor:  true,
			SoftwareUpdateState:   devicepb.SoftwareUpdateState_IDLE,
			ObstructionStats:      &devicepb.DishObstructionStats{FractionObstructed: 0.02, ValidS: 100, CurrentlyObstructed: false},
			GpsStats:              &devicepb.DishGpsStats{GpsValid: true, GpsSats: 8},
			AlignmentStats:        &devicepb.AlignmentStats{TiltAngleDeg: 3},
			Alerts:                &devicepb.DishAlerts{ThermalThrottle: true},
		},
		History: &devicepb.DishGetHistoryResponse{
			Current:               3,
			PopPingDropRate:       []float32{0, 0.1, 0},
			PopPingLatencyMs:      []float32{20, 21, 22},
			DownlinkThroughputBps: []float32{1, 2, 3},
			UplinkThroughputBps:   []float32{4, 5, 6},
			PowerIn:               []float32{50, 51, 52},
			Outages: []*devicepb.DishOutage{{
				Cause: devicepb.DishOutage_OBSTRUCTED, StartTimestampNs: gpsNanos(time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)), DurationNs: uint64(2 * time.Second),
			}},
		},
		Map: &devicepb.DishGetObstructionMapResponse{
			NumRows: 2, NumCols: 2, Snr: []float32{0, 1, 2, 3},
		},
		Info: &devicepb.DeviceInfo{Id: "ut1", SoftwareVersion: "2026.12.0", BoardRev: 4, CountryCode: "US", HardwareVersion: "rev3"},
		Location: &devicepb.GetLocationResponse{
			Lla:    &devicepb.LLAPosition{Lat: 1, Lon: 2, Alt: 3},
			Source: devicepb.PositionSource_GPS,
		},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)

	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: addr, SourceIP: "127.0.0.1",
		Timeout: 2 * time.Second, StatusInterval: time.Second,
		HistoryInterval: time.Second, MapInterval: time.Second,
		Clock: clock.NewFake(now),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success {
		t.Fatalf("collect failed: %v", res.Problem)
	}
	if srv.PeerIP() != "127.0.0.1" {
		t.Fatalf("peer = %q", srv.PeerIP())
	}
	if !hasSample(res.Samples, model.MetricStarlinkPopPingLatencyMs, 32) {
		t.Fatalf("missing latency in %+v", res.Samples)
	}
	if !hasSample(res.Samples, model.MetricStarlinkPowerIn, 52) {
		t.Fatal("missing power_in")
	}
	var info starlink.Info
	var gotMap starlink.Map
	var outages []starlink.Outage
	for _, blob := range res.Blobs {
		switch blob.Kind {
		case model.BlobStarlinkInfo:
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		case model.BlobStarlinkMap:
			if err := json.Unmarshal(blob.Data, &gotMap); err != nil {
				t.Fatal(err)
			}
		case model.BlobStarlinkOutages:
			if err := json.Unmarshal(blob.Data, &outages); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.SoftwareVersion != "2026.12.0" || info.Location != "enabled" {
		t.Fatalf("info = %+v", info)
	}
	if gotMap.Rows != 2 || len(gotMap.SNR) != 4 {
		t.Fatalf("map = %+v", gotMap)
	}
	wantStart := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	if len(outages) != 1 || outages[0].Cause != "OBSTRUCTED" || !outages[0].Start.Equal(wantStart) {
		t.Fatalf("outages = %+v, want start %s", outages, wantStart)
	}
	png, err := starlink.RenderMapPNG(mustBlob(t, res.Blobs, model.BlobStarlinkMap))
	if err != nil || len(png) < 8 || string(png[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("png: %v len %d", err, len(png))
	}
}

func TestLocationPermissionDenied(t *testing.T) {
	srv := &fake.Server{
		Status:         &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:        &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:            &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		Info:           &devicepb.DeviceInfo{Id: "ut"},
		LocationDenied: true,
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	col, err := starlink.New(starlink.Options{Name: "dish", Address: addr, Clock: clock.NewFake(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success {
		t.Fatalf("permission denied treated as failure: %v", res.Problem)
	}
	var info starlink.Info
	for _, blob := range res.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.Location != "disabled" {
		t.Fatalf("location = %q", info.Location)
	}
}

func TestLocationTransportErrorIsUnknown(t *testing.T) {
	srv := &fake.Server{
		Status:      &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:     &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:         &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		Info:        &devicepb.DeviceInfo{Id: "ut"},
		LocationErr: status.Error(codes.Unavailable, "dish transport down"),
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	col, err := starlink.New(starlink.Options{Name: "dish", Address: addr, Clock: clock.NewFake(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success {
		t.Fatalf("transport error treated as failure: %v", res.Problem)
	}
	var info starlink.Info
	for _, blob := range res.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if info.Location != "unknown" {
		t.Fatalf("location = %q, want unknown", info.Location)
	}
}

func TestHistoryOnlySamplesAreStampedInThePast(t *testing.T) {
	srv := &fake.Server{
		Status:   &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:  &devicepb.DishGetHistoryResponse{Current: 4, PopPingDropRate: []float32{0, 0, 0, 0}, PopPingLatencyMs: []float32{10, 11, 12, 13}, DownlinkThroughputBps: []float32{1, 1, 1, 1}, UplinkThroughputBps: []float32{1, 1, 1, 1}},
		Map:      &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		Info:     &devicepb.DeviceInfo{Id: "ut"},
		Location: &devicepb.GetLocationResponse{Lla: &devicepb.LLAPosition{Lat: 1, Lon: 2, Alt: 3}},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	clk := clock.NewFake(time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC))
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: addr, Clock: clk,
		StatusInterval: time.Hour, HistoryInterval: time.Second, MapInterval: time.Hour,
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !first.Success || len(first.Samples) == 0 {
		t.Fatalf("first collect = %+v", first)
	}
	clk.Advance(time.Second)
	srv.History = &devicepb.DishGetHistoryResponse{Current: 6, PopPingDropRate: []float32{0, 0, 0, 0}, PopPingLatencyMs: []float32{14, 15, 16, 17}, DownlinkThroughputBps: []float32{1, 1, 1, 1}, UplinkThroughputBps: []float32{1, 1, 1, 1}}
	hist, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !hist.Success || len(hist.Samples) == 0 {
		t.Fatalf("history collect = %+v", hist)
	}
	if !hist.Samples[0].Time.Before(clk.Now()) {
		t.Fatalf("history Samples[0].Time = %s, want before poll clock %s", hist.Samples[0].Time, clk.Now())
	}
}

func TestHistoryStitchAdvanceWrapReset(t *testing.T) {
	srv := &fake.Server{
		Status: &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{SoftwareVersion: "fw"}},
		Map:    &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		Info:   &devicepb.DeviceInfo{SoftwareVersion: "fw"},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)

	clk := clock.NewFake(time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC))
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: addr, Clock: clk,
		StatusInterval: time.Hour, HistoryInterval: time.Second, MapInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	setHistory(srv, 4, []float32{10, 11, 12, 13})
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := countSeries(res.Samples, model.MetricStarlinkPopPingLatencyMs); n != 5 {
		t.Fatalf("first pull samples = %d", n)
	}

	clk.Advance(time.Second)
	setHistory(srv, 6, []float32{12, 13, 14, 15})
	res, err = col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := countSeries(res.Samples, model.MetricStarlinkPopPingLatencyMs); n != 2 {
		t.Fatalf("advance samples = %d", n)
	}
	if !hasSample(res.Samples, model.MetricStarlinkPopPingLatencyMs, 15) {
		t.Fatal("missing newest latency")
	}

	clk.Advance(time.Second)
	setHistory(srv, 8, []float32{20, 21, 22, 23})
	res, err = col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := countSeries(res.Samples, model.MetricStarlinkPopPingLatencyMs); n != 2 {
		t.Fatalf("wrap samples = %d", n)
	}

	clk.Advance(time.Second)
	setHistory(srv, 2, []float32{1, 2})
	res, err = col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := countSeries(res.Samples, model.MetricStarlinkPopPingLatencyMs); n != 2 {
		t.Fatalf("reset samples = %d", n)
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := config.Default()
	cfg.Starlink = []config.StarlinkDish{{Name: "dish", SourceIP: "not-an-ip"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "sourceIp") {
		t.Fatalf("bad sourceIp: %v", err)
	}
	cfg.Starlink = []config.StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200", SourceIP: "::1"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "family") {
		t.Fatalf("family mismatch: %v", err)
	}
	cfg.Starlink = []config.StarlinkDish{{Name: "dish", StatusInterval: "500ms"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("interval below 1s accepted")
	}
	cfg.Starlink = []config.StarlinkDish{{Name: "dish"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	prepared, err := config.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prepared), config.DefaultStarlinkAddress) {
		t.Fatalf("default address missing:\n%s", prepared)
	}
}

func setHistory(srv *fake.Server, current uint64, latency []float32) {
	drop := make([]float32, len(latency))
	down := make([]float32, len(latency))
	up := make([]float32, len(latency))
	srv.History = &devicepb.DishGetHistoryResponse{
		Current: current, PopPingDropRate: drop, PopPingLatencyMs: latency,
		DownlinkThroughputBps: down, UplinkThroughputBps: up,
	}
}

func hasSample(samples []model.Sample, name string, value float64) bool {
	for _, s := range samples {
		if s.Series.Name == name && s.Value == value {
			return true
		}
	}
	return false
}

func countSeries(samples []model.Sample, name string) int {
	n := 0
	for _, s := range samples {
		if s.Series.Name == name {
			n++
		}
	}
	return n
}

// gpsNanos is the dish encoding of t: nanoseconds since the GPS epoch,
// with GPS time 18 seconds ahead of UTC.
func gpsNanos(t time.Time) int64 {
	const gpsEpochUnix = 315964800
	const gpsLeapSeconds = 18
	gpsSec := t.Unix() - gpsEpochUnix + gpsLeapSeconds
	return gpsSec*1_000_000_000 + int64(t.Nanosecond())
}

func mustBlob(t *testing.T, blobs []model.Blob, kind string) []byte {
	t.Helper()
	for _, blob := range blobs {
		if blob.Kind == kind {
			return blob.Data
		}
	}
	t.Fatalf("missing blob %s", kind)
	return nil
}
