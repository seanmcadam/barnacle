// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fake is an in-process SpaceX.API.Device.Device/Handle server.
package fake

import (
	"context"
	"net"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
)

// Server is a dish stand-in. Tests fill the response fields they need.
type Server struct {
	devicepb.UnimplementedDeviceServer

	mu sync.Mutex

	Status   *devicepb.DishGetStatusResponse
	History  *devicepb.DishGetHistoryResponse
	Map      *devicepb.DishGetObstructionMapResponse
	Info     *devicepb.DeviceInfo
	Location *devicepb.GetLocationResponse

	LocationDenied       bool
	LocationErr          error
	LocationStatusDenied bool
	HistoryErr           error
	MapErr               error
	InfoErr              error
	EmptyStatus          bool
	EmptyHistory         bool
	EmptyMap             bool
	EmptyInfo            bool
	HandleWait           <-chan struct{}
	LastPeer             string
	Calls                []string
}

// Start listens on addr and serves Handle. The caller stops it with Stop.
func Start(addr string, srv *Server) (string, *grpc.Server, net.Listener, error) {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, nil, err
	}
	gs := grpc.NewServer()
	devicepb.RegisterDeviceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	return lis.Addr().String(), gs, lis, nil
}

// Handle records the RPC and returns the matching canned response.
func (s *Server) Handle(ctx context.Context, req *devicepb.Request) (*devicepb.Response, error) {
	s.mu.Lock()
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		s.LastPeer = p.Addr.String()
	}
	wait := s.HandleWait
	s.mu.Unlock()
	if wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.GetRequest().(type) {
	case *devicepb.Request_GetStatus:
		s.Calls = append(s.Calls, "get_status")
		if s.EmptyStatus {
			return &devicepb.Response{}, nil
		}
		return &devicepb.Response{Response: &devicepb.Response_DishGetStatus{DishGetStatus: s.Status}}, nil
	case *devicepb.Request_GetHistory:
		s.Calls = append(s.Calls, "get_history")
		if s.HistoryErr != nil {
			return nil, s.HistoryErr
		}
		if s.EmptyHistory {
			return &devicepb.Response{}, nil
		}
		return &devicepb.Response{Response: &devicepb.Response_DishGetHistory{DishGetHistory: s.History}}, nil
	case *devicepb.Request_DishGetObstructionMap:
		s.Calls = append(s.Calls, "dish_get_obstruction_map")
		if s.MapErr != nil {
			return nil, s.MapErr
		}
		if s.EmptyMap {
			return &devicepb.Response{}, nil
		}
		return &devicepb.Response{Response: &devicepb.Response_DishGetObstructionMap{DishGetObstructionMap: s.Map}}, nil
	case *devicepb.Request_GetDeviceInfo:
		s.Calls = append(s.Calls, "get_device_info")
		if s.InfoErr != nil {
			return nil, s.InfoErr
		}
		if s.EmptyInfo {
			return &devicepb.Response{}, nil
		}
		return &devicepb.Response{Response: &devicepb.Response_GetDeviceInfo{GetDeviceInfo: &devicepb.GetDeviceInfoResponse{DeviceInfo: s.Info}}}, nil
	case *devicepb.Request_GetLocation:
		s.Calls = append(s.Calls, "get_location")
		if s.LocationDenied {
			return nil, status.Error(codes.PermissionDenied, "location disabled")
		}
		if s.LocationErr != nil {
			return nil, s.LocationErr
		}
		if s.LocationStatusDenied {
			return &devicepb.Response{Status: &devicepb.Status{Code: int32(codes.PermissionDenied)}}, nil
		}
		return &devicepb.Response{Response: &devicepb.Response_GetLocation{GetLocation: s.Location}}, nil
	default:
		s.Calls = append(s.Calls, "unknown")
		return nil, status.Error(codes.Unimplemented, "read-only fake")
	}
}

// PeerIP is the host part of the last client address.
func (s *Server) PeerIP() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	host, _, err := net.SplitHostPort(s.LastPeer)
	if err != nil {
		return s.LastPeer
	}
	return host
}
