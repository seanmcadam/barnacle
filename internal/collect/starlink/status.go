// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

import (
	"context"
	"errors"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
)

const statusTimeout = 2 * time.Second

// DishStatus is the read-only get_status facts a scan can record.
// Location is omitted. The client never sends a write RPC.
type DishStatus struct {
	HardwareVersion     string
	SoftwareVersion     string
	State               string
	UptimeS             uint64
	CurrentlyObstructed bool
	FractionObstructed  float64
	PopPingLatencyMs    float64
	PopPingDropRate     float64
}

// ReadDishStatus dials addr and reads get_status. A missing dish or a
// timeout is returned to the caller. ReadDishStatus does not invent
// firmware or obstruction values.
func ReadDishStatus(ctx context.Context, addr string) (DishStatus, error) {
	if err := ctx.Err(); err != nil {
		return DishStatus{}, err
	}
	if addr == "" {
		return DishStatus{}, errors.New("starlink: empty address")
	}
	timeout := statusTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remain := time.Until(deadline); remain < timeout {
			timeout = remain
		}
	}
	if timeout <= 0 {
		return DishStatus{}, context.DeadlineExceeded
	}
	rpcCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialDish(rpcCtx, addr, "")
	if err != nil {
		return DishStatus{}, err
	}
	defer func() { _ = conn.Close() }()
	resp, err := devicepb.NewDeviceClient(conn).Handle(rpcCtx, &devicepb.Request{
		Request: &devicepb.Request_GetStatus{GetStatus: &devicepb.GetStatusRequest{}},
	})
	if err != nil {
		return DishStatus{}, err
	}
	st := resp.GetDishGetStatus()
	if st == nil {
		return DishStatus{}, errors.New("starlink: get_status returned no dish status")
	}
	out := DishStatus{
		State:            dishState(st),
		PopPingLatencyMs: float64(st.GetPopPingLatencyMs()),
		PopPingDropRate:  float64(st.GetPopPingDropRate()),
	}
	if di := st.GetDeviceInfo(); di != nil {
		out.HardwareVersion = di.GetHardwareVersion()
		out.SoftwareVersion = di.GetSoftwareVersion()
	}
	if ds := st.GetDeviceState(); ds != nil {
		out.UptimeS = ds.GetUptimeS()
	}
	if obs := st.GetObstructionStats(); obs != nil {
		out.CurrentlyObstructed = obs.GetCurrentlyObstructed()
		out.FractionObstructed = float64(obs.GetFractionObstructed())
	}
	return out, nil
}
