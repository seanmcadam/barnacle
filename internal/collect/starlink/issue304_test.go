// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestResolveFailureKeepsStableTargetLabel(t *testing.T) {
	when := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	col, err := starlink.New(starlink.Options{
		Name: "dish", Address: "dish.example:9200", Clock: clock.NewFake(when),
		Lookup: func(context.Context, string, string) ([]net.IP, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "dish.example", IsNotFound: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil || len(got.Samples) != 1 {
		t.Fatalf("resolve miss = %+v", got)
	}
	if target := labelTarget(got.Samples[0].Series.Labels); target != "dish" {
		t.Fatalf("target %q", target)
	}

	timed, err := starlink.New(starlink.Options{
		Name: "dish", Address: "dish.example:9200", Clock: clock.NewFake(when),
		Lookup: func(context.Context, string, string) ([]net.IP, error) {
			return nil, context.DeadlineExceeded
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = timed.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if target := labelTarget(got.Samples[0].Series.Labels); target != "dish" {
		t.Fatalf("timeout target %q", target)
	}
}

func labelTarget(labels []model.Label) string {
	for _, label := range labels {
		if label.Name == model.LabelTarget {
			return label.Value
		}
	}
	return ""
}
