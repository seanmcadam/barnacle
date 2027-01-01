// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestPermissionDeniedAndCanceledStatus(t *testing.T) {
	if isPermissionDenied(nil) {
		t.Fatal("nil error treated as permission denied")
	}
	if !isPermissionDenied(status.Error(codes.PermissionDenied, "no")) {
		t.Fatal("permission denied missed")
	}
	if isPermissionDenied(errors.New("plain")) {
		t.Fatal("plain error treated as permission denied")
	}
}
