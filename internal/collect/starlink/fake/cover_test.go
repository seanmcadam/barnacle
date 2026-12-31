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

	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
)

func TestStartRejectsBadAddress(t *testing.T) {
	if _, _, _, err := Start("256.0.0.1:0", &Server{}); err == nil {
		t.Fatal("invalid listen address accepted")
	}
}

func TestLocationAndPeerWithoutPort(t *testing.T) {
	srv := &Server{Location: &devicepb.GetLocationResponse{}}
	resp, err := srv.Handle(context.Background(), &devicepb.Request{Request: &devicepb.Request_GetLocation{GetLocation: &devicepb.GetLocationRequest{}}})
	if err != nil || resp.GetGetLocation() == nil {
		t.Fatalf("location %+v %v", resp, err)
	}
	srv.LastPeer = "dish"
	if srv.PeerIP() != "dish" {
		t.Fatalf("peer %q", srv.PeerIP())
	}
}
