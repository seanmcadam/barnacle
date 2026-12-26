// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
)

func TestHandleAndLocationDenied(t *testing.T) {
	srv := &Server{
		Status:         &devicepb.DishGetStatusResponse{PopPingLatencyMs: 12},
		History:        &devicepb.DishGetHistoryResponse{Current: 1},
		Map:            &devicepb.DishGetObstructionMapResponse{NumRows: 1, NumCols: 1},
		Info:           &devicepb.DeviceInfo{Id: "ut1"},
		LocationDenied: true,
	}
	addr, gs, lis, err := Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := devicepb.NewDeviceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, err := client.Handle(ctx, &devicepb.Request{Request: &devicepb.Request_GetStatus{GetStatus: &devicepb.GetStatusRequest{}}})
	if err != nil || st.GetDishGetStatus().GetPopPingLatencyMs() != 12 {
		t.Fatalf("status %+v %v", st, err)
	}
	if _, err := client.Handle(ctx, &devicepb.Request{Request: &devicepb.Request_GetHistory{GetHistory: &devicepb.GetHistoryRequest{}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(ctx, &devicepb.Request{Request: &devicepb.Request_DishGetObstructionMap{DishGetObstructionMap: &devicepb.DishGetObstructionMapRequest{}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(ctx, &devicepb.Request{Request: &devicepb.Request_GetDeviceInfo{GetDeviceInfo: &devicepb.GetDeviceInfoRequest{}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Handle(ctx, &devicepb.Request{Request: &devicepb.Request_GetLocation{GetLocation: &devicepb.GetLocationRequest{}}}); err == nil {
		t.Fatal("denied location succeeded")
	} else if status.Code(err) == 0 {
		t.Fatalf("location error %v", err)
	}
	if srv.PeerIP() == "" {
		t.Fatal("missing peer")
	}
	if _, err := srv.Handle(context.Background(), &devicepb.Request{}); err == nil {
		t.Fatal("unknown request succeeded")
	}
}
