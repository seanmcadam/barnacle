// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package canned

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ping"
)

func TestPing(t *testing.T) {
	p := &Pinger{Output: []byte("192.0.2.10 : 1.00\n")}
	got, err := p.Ping(context.Background(), ping.Spec{Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "192.0.2.10 : 1.00\n" || len(p.Specs) != 1 || p.Specs[0].Address != "192.0.2.10" {
		t.Fatalf("got %q specs %+v", got, p.Specs)
	}
	p.Err = errors.New("down")
	if _, err := p.Ping(context.Background(), ping.Spec{Address: "192.0.2.10"}); err == nil {
		t.Fatal("expected the canned error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Ping(ctx, ping.Spec{}); err == nil {
		t.Fatal("cancelled ping returned nil")
	}
}
