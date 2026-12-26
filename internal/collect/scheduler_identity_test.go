// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"context"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/notify/null"
)

type shiftingCollector struct {
	name    string
	id      string
	success bool
}

func (c *shiftingCollector) Name() string { return c.name }

func (c *shiftingCollector) Identity() string { return c.id }

func (c *shiftingCollector) Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	return Result{Success: c.success}, nil
}

func TestSchedulerAdoptsCanonicalIdentity(t *testing.T) {
	t.Run("updown: a name-keyed outage closes when the collector identity becomes an IP", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clk, []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		named, err := store.ListOutages(ctx, "gateway")
		if err != nil {
			t.Fatal(err)
		}
		if len(named) != 1 || !named[0].End.IsZero() {
			t.Fatalf("name outages = %+v", named)
		}

		col.id = "192.0.2.10"
		col.success = true
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		named, err = store.ListOutages(ctx, "gateway")
		if err != nil {
			t.Fatal(err)
		}
		if len(named) != 1 || named[0].End.IsZero() {
			t.Fatalf("name outage stayed open: %+v", named)
		}
		ipOut, err := store.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		for _, outage := range ipOut {
			if outage.End.IsZero() {
				t.Fatalf("ip outage stayed open: %+v", ipOut)
			}
		}
	})
}
