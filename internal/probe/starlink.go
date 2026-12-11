// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"fmt"
	"io"
	"net"
)

// http2Preface is the connection preface a gRPC client writes. The dish
// API is gRPC on HTTP/2. Which Starlink series to store is still an open
// decision, so the probe only checks that a server accepts this preface
// and answers with a SETTINGS frame. That is "Starlink device present".
var http2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// DialStarlink writes the gRPC preface and reports whether a SETTINGS
// frame came back. A timeout or a refused connection is returned to the
// caller; DialStarlink does not invent a dish.
func DialStarlink(ctx context.Context, addr string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return false, err
		}
	}
	if _, err := conn.Write(http2Preface); err != nil {
		return false, err
	}
	frame := make([]byte, 9)
	if _, err := io.ReadFull(conn, frame); err != nil {
		return false, err
	}
	if frame[3] != 4 {
		return false, fmt.Errorf("probe: starlink frame type %d", frame[3])
	}
	return true, nil
}
