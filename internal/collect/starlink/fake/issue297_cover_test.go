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

func TestHandleWaitCanceled(t *testing.T) {
	wait := make(chan struct{})
	srv := &Server{HandleWait: wait, Status: &devicepb.DishGetStatusResponse{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := srv.Handle(ctx, &devicepb.Request{Request: &devicepb.Request_GetStatus{GetStatus: &devicepb.GetStatusRequest{}}}); err == nil {
		t.Fatal("canceled wait succeeded")
	}
}
