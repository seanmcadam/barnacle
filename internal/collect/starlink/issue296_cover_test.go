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

func TestCollectCancelDuringRPCAndBlobErrors(t *testing.T) {
	hold := make(chan struct{})
	srv := &fake.Server{
		HandleWait: hold,
		Status:     &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:    &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:        &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := col.Collect(ctx)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	close(hold)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled collect stored a result")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled collect did not return")
	}

	hist := &fake.Server{
		Status:     &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		HistoryErr: status.Error(codes.Unavailable, "history down"),
		Map:        &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
	}
	histAddr, histGS, _, err := fake.Start("127.0.0.1:0", hist)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(histGS.Stop)
	histCol, err := starlink.New(starlink.Options{Name: "dish", Address: histAddr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err := histCol.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Problem == nil {
		t.Fatalf("history error %+v", got)
	}

	mapped := &fake.Server{
		Status:  &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History: &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		MapErr:  status.Error(codes.Unavailable, "map down"),
	}
	mapAddr, mapGS, _, err := fake.Start("127.0.0.1:0", mapped)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mapGS.Stop)
	mapCol, err := starlink.New(starlink.Options{Name: "dish", Address: mapAddr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err = mapCol.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Problem == nil {
		t.Fatalf("map error %+v", got)
	}

	info := &fake.Server{
		Status:               &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:              &devicepb.DishGetHistoryResponse{Current: 2, PopPingDropRate: []float32{0, 0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1, 1}, UplinkThroughputBps: []float32{1, 1}, Outages: []*devicepb.DishOutage{nil, {Cause: devicepb.DishOutage_UNKNOWN}}},
		Map:                  &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		EmptyInfo:            true,
		LocationStatusDenied: true,
	}
	infoAddr, infoGS, _, err := fake.Start("127.0.0.1:0", info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(infoGS.Stop)
	infoCol, err := starlink.New(starlink.Options{Name: "dish", Address: infoAddr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got, err = infoCol.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var decoded starlink.Info
	for _, blob := range got.Blobs {
		if blob.Kind == model.BlobStarlinkInfo {
			if err := json.Unmarshal(blob.Data, &decoded); err != nil {
				t.Fatal(err)
			}
		}
	}
	if decoded.Location != "disabled" {
		t.Fatalf("location %q", decoded.Location)
	}

	infoErr := &fake.Server{
		Status:  &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History: &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:     &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
		InfoErr: errors.New("info down"),
	}
	infoErrAddr, infoErrGS, _, err := fake.Start("127.0.0.1:0", infoErr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(infoErrGS.Stop)
	infoErrCol, err := starlink.New(starlink.Options{Name: "dish", Address: infoErrAddr, Clock: clock.NewFake(time.Now()), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := infoErrCol.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryResetAndReadStatusEdges(t *testing.T) {
	srv := &fake.Server{
		Status:  &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History: &devicepb.DishGetHistoryResponse{Current: 4, PopPingDropRate: []float32{0, 0}, PopPingLatencyMs: []float32{1, 1}, DownlinkThroughputBps: []float32{1, 1}, UplinkThroughputBps: []float32{1, 1}},
		Map:     &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
	}
	addr, gs, _, err := fake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	clk := clock.NewFake(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC))
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: addr, Clock: clk, Timeout: 2 * time.Second,
		StatusInterval: time.Hour, HistoryInterval: time.Millisecond, MapInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := col.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.History = &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0, 0}, PopPingLatencyMs: []float32{1, 1}, DownlinkThroughputBps: []float32{1, 1}, UplinkThroughputBps: []float32{1, 1}}
	clk.Advance(time.Second)
	if _, err := col.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := starlink.ReadDishStatus(context.Background(), ""); err == nil {
		t.Fatal("empty address accepted")
	}
	if _, err := starlink.ReadDishStatus(pastDeadline{}, addr); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("past deadline %v", err)
	}
	if _, err := starlink.ReadDishStatus(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("missing dish accepted")
	}

	hold := make(chan struct{})
	histWait := &fake.Server{
		HandleWait: hold,
		Status:     &devicepb.DishGetStatusResponse{DeviceInfo: &devicepb.DeviceInfo{Id: "ut"}},
		History:    &devicepb.DishGetHistoryResponse{Current: 1, PopPingDropRate: []float32{0}, PopPingLatencyMs: []float32{1}, DownlinkThroughputBps: []float32{1}, UplinkThroughputBps: []float32{1}},
		Map:        &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1, Snr: []float32{1}},
	}
	waitAddr, waitGS, _, err := fake.Start("127.0.0.1:0", histWait)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(waitGS.Stop)
	clk = clock.NewFake(time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC))
	waitCol, err := starlink.New(starlink.Options{
		Name: "dish", Address: waitAddr, Clock: clk, Timeout: 2 * time.Second,
		StatusInterval: time.Hour, HistoryInterval: time.Millisecond, MapInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	histWait.HandleWait = nil
	if _, err := waitCol.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	histWait.HandleWait = hold
	clk.Advance(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := waitCol.Collect(ctx)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	close(hold)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled history collect stored a result")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled history collect did not return")
	}
}

type pastDeadline struct{}

func (pastDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }
func (pastDeadline) Done() <-chan struct{}       { return nil }
func (pastDeadline) Err() error                  { return nil }
func (pastDeadline) Value(any) any               { return nil }
