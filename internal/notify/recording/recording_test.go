// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package recording

import (
	"context"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestNotify(t *testing.T) {
	t.Run("recording keeps the Alert", func(t *testing.T) {
		alert := model.Alert{
			Time:    time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC),
			Target:  "pi",
			Name:    "latency",
			State:   model.StateWarn,
			Message: "latency 80.00 ms",
		}
		rec := &Recording{}
		if err := rec.Notify(context.Background(), alert); err != nil {
			t.Fatal(err)
		}
		got := rec.Alerts()
		if len(got) != 1 || got[0] != alert {
			t.Fatalf("alerts = %+v", got)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := rec.Notify(ctx, alert); err == nil {
			t.Fatal("cancelled notify returned nil")
		}
		if len(rec.Alerts()) != 1 {
			t.Fatal("cancelled notify was stored")
		}
	})
}
