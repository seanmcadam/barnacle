// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestListLogsTail(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	var events []model.LogEvent
	for i := 0; i < 10; i++ {
		events = append(events, model.LogEvent{
			Time: start.Add(time.Duration(i) * time.Second), Host: "pi", Severity: 6,
			Message: fmt.Sprintf("m%d", i),
		})
	}
	if err := db.AppendLogs(ctx, events); err != nil {
		t.Fatal(err)
	}
	got, err := db.ListLogsTail(ctx, start, start.Add(time.Minute), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Message != "m7" || got[2].Message != "m9" {
		t.Fatalf("%+v", got)
	}
}
