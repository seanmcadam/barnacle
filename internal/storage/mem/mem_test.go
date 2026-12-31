// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package mem

import (
	"context"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/storagetest"
)

func TestConformance(t *testing.T) {
	storagetest.Conformance(t, func(t *testing.T) storage.Store {
		t.Helper()
		s, err := Open()
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestOpenReportsFSError(t *testing.T) {
	orig := openStore
	openStore = func() (storage.Store, error) {
		return nil, errOpen
	}
	t.Cleanup(func() { openStore = orig })
	s, err := Open()
	if err != errOpen {
		t.Fatalf("Open error = %v, want %v", err, errOpen)
	}
	if s != nil {
		t.Fatal("Open returned a store after the filesystem failed")
	}
}

var errOpen = errString("open failed")

type errString string

func (e errString) Error() string { return string(e) }

func TestMemWritesSchema(t *testing.T) {
	s, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	got, err := s.SchemaVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != storage.SchemaVersion {
		t.Fatalf("schema = %q", got)
	}
}

func TestMemEmptyAfterClose(t *testing.T) {
	t.Run("store: mem is empty after close and a new OpenMem", func(t *testing.T) {
		ctx := context.Background()
		s, err := Open()
		if err != nil {
			t.Fatal(err)
		}
		series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		if err := s.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s2, err := Open()
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := s2.Close(); err != nil {
				t.Error(err)
			}
		}()
		got, err := s2.QuerySamples(ctx, series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("samples survived a new OpenMem: %+v", got)
		}
	})
}
