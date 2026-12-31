// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package storagetest

import (
	"fmt"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/storage"
)

type fatalStop struct{}

type stubTB struct {
	testing.TB
	failed bool
}

func (s *stubTB) Helper() {}

func (s *stubTB) Fatal(args ...any) {
	s.failed = true
	panic(fatalStop{})
}

func (s *stubTB) Fatalf(format string, args ...any) {
	s.failed = true
	panic(fatalStop{})
}

func (s *stubTB) Errorf(format string, args ...any) {
	s.failed = true
}

func expectHelperFail(t *testing.T, fn func(testing.TB)) {
	t.Helper()
	stub := &stubTB{TB: t}
	defer func() {
		rec := recover()
		if rec != nil {
			if _, ok := rec.(fatalStop); !ok {
				t.Fatalf("helper panicked: %v", rec)
			}
		}
		if !stub.failed {
			t.Fatal("helper succeeded against a sabotaged store")
		}
	}()
	fn(stub)
}

func TestFakeStorePassesHelpers(t *testing.T) {
	helpers := []func(testing.TB, storage.Store){
		testSeriesID,
		testChunkRoundTrip,
		testLatestSample,
		testEarliestSample,
		testRollup5m,
		testRollup1h,
		testRollupSkipsNaN,
		testDeleteRange,
		testRetain,
		testLogs,
		testListLogsTail,
		testScan,
		testOutage,
		testAlertAndTrap,
		testTrapSourceIndex,
		testBlob,
		testSchemaAndIPSeries,
		testTargetMetaRename,
		testOutageCanonicalIP,
		testRetainIPKeyed,
		testCheckLabeledSeries,
	}
	for i, helper := range helpers {
		helper := helper
		t.Run(fmt.Sprintf("helper-%d", i), func(t *testing.T) {
			s := newFakeStore("")
			t.Cleanup(func() { _ = s.Close() })
			helper(t, s)
		})
	}
}

func TestHelpersRejectSabotagedStore(t *testing.T) {
	cases := []struct {
		sabotage string
		helper   func(testing.TB, storage.Store)
	}{
		{"series-id-error", testSeriesID},
		{"series-id-zero", testSeriesID},
		{"series-id-collide", testSeriesID},
		{"series-id-changed", testSeriesID},
		{"append-samples-error", testChunkRoundTrip},
		{"query-samples-error", testChunkRoundTrip},
		{"query-samples-empty", testChunkRoundTrip},
		{"query-samples-wrong", testChunkRoundTrip},
		{"latest-error", testLatestSample},
		{"latest-wrong", testLatestSample},
		{"latest-absent", testLatestSample},
		{"latest-missing-present", testLatestSample},
		{"earliest-error", testEarliestSample},
		{"earliest-wrong", testEarliestSample},
		{"earliest-missing-present", testEarliestSample},
		{"append-samples-error", testRollup5m},
		{"rollup-width-ok", testRollup5m},
		{"rollup-error", testRollup5m},
		{"rollup-empty", testRollup5m},
		{"rollup-wrong", testRollup5m},
		{"append-samples-error", testRollup1h},
		{"rollup-error", testRollup1h},
		{"rollup-empty", testRollup1h},
		{"rollup-wrong", testRollup1h},
		{"append-samples-error", testRollupSkipsNaN},
		{"rollup-error", testRollupSkipsNaN},
		{"rollup-empty", testRollupSkipsNaN},
		{"rollup-wrong", testRollupSkipsNaN},
		{"rollup-nan-kept", testRollupSkipsNaN},
		{"append-samples-error", testDeleteRange},
		{"append-logs-error", testDeleteRange},
		{"append-alerts-error", testDeleteRange},
		{"append-traps-error", testDeleteRange},
		{"put-outage-error", testDeleteRange},
		{"retain-error", testDeleteRange},
		{"retain-noop", testDeleteRange},
		{"query-samples-wrong", testDeleteRange},
		{"rollup-wrong", testDeleteRange},
		{"query-logs-wrong", testDeleteRange},
		{"query-alerts-wrong", testDeleteRange},
		{"query-traps-wrong", testDeleteRange},
		{"list-outages-wrong", testDeleteRange},
		{"append-samples-error", testRetain},
		{"append-logs-error", testRetain},
		{"append-alerts-error", testRetain},
		{"append-traps-error", testRetain},
		{"retain-error", testRetain},
		{"retain-noop", testRetain},
		{"query-samples-wrong", testRetain},
		{"query-logs-wrong", testRetain},
		{"query-alerts-wrong", testRetain},
		{"query-traps-wrong", testRetain},
		{"append-logs-error", testLogs},
		{"query-logs-error", testLogs},
		{"query-logs-wrong", testLogs},
		{"list-logs-error", testLogs},
		{"list-logs-wrong", testLogs},
		{"append-logs-error", testListLogsTail},
		{"list-logs-error", testListLogsTail},
		{"list-logs-wrong", testListLogsTail},
		{"append-logs-error", testScan},
		{"append-alerts-error", testScan},
		{"append-traps-error", testScan},
		{"scan-logs-error", testScan},
		{"list-logs-wrong", testScan},
		{"scan-alerts-wrong", testScan},
		{"query-alerts-wrong", testScan},
		{"scan-traps-wrong", testScan},
		{"query-traps-wrong", testScan},
		{"scan-logs-ignore-stop", testScan},
		{"nil-scan-ok", testScan},
		{"put-outage-error", testOutage},
		{"list-outages-error", testOutage},
		{"list-outages-empty", testOutage},
		{"list-outages-wrong", testOutage},
		{"append-alerts-error", testAlertAndTrap},
		{"append-traps-error", testAlertAndTrap},
		{"query-alerts-error", testAlertAndTrap},
		{"query-alerts-wrong", testAlertAndTrap},
		{"query-traps-error", testAlertAndTrap},
		{"query-traps-wrong", testAlertAndTrap},
		{"append-traps-error", testTrapSourceIndex},
		{"traps-by-source-error", testTrapSourceIndex},
		{"traps-by-source-wrong", testTrapSourceIndex},
		{"retain-error", testTrapSourceIndex},
		{"put-blob-error", testBlob},
		{"latest-blob-error", testBlob},
		{"latest-blob-wrong", testBlob},
		{"retain-error", testBlob},
		{"latest-blob-kept", testBlob},
		{"schema-error", testSchemaAndIPSeries},
		{"schema-wrong", testSchemaAndIPSeries},
		{"series-id-error", testSchemaAndIPSeries},
		{"series-id-zero", testSchemaAndIPSeries},
		{"append-samples-error", testSchemaAndIPSeries},
		{"query-samples-wrong", testSchemaAndIPSeries},
		{"list-series-error", testSchemaAndIPSeries},
		{"list-series-empty", testSchemaAndIPSeries},
		{"series-id-error", testTargetMetaRename},
		{"put-meta-error", testTargetMetaRename},
		{"get-meta-error", testTargetMetaRename},
		{"get-meta-wrong", testTargetMetaRename},
		{"series-id-changed", testTargetMetaRename},
		{"put-meta-hostname-ok", testTargetMetaRename},
		{"put-outage-error", testOutageCanonicalIP},
		{"list-outages-error", testOutageCanonicalIP},
		{"list-outages-wrong", testOutageCanonicalIP},
		{"list-outages-empty", testOutageCanonicalIP},
		{"put-meta-error", testRetainIPKeyed},
		{"put-outage-error", testRetainIPKeyed},
		{"append-logs-error", testRetainIPKeyed},
		{"append-alerts-error", testRetainIPKeyed},
		{"append-traps-error", testRetainIPKeyed},
		{"retain-error", testRetainIPKeyed},
		{"retain-noop", testRetainIPKeyed},
		{"list-outages-wrong", testRetainIPKeyed},
		{"list-logs-wrong", testRetainIPKeyed},
		{"query-alerts-wrong", testRetainIPKeyed},
		{"query-traps-wrong", testRetainIPKeyed},
		{"traps-by-source-wrong", testRetainIPKeyed},
		{"get-meta-wrong", testRetainIPKeyed},
		{"append-samples-error", testCheckLabeledSeries},
		{"series-id-error", testCheckLabeledSeries},
		{"rollup-error", testCheckLabeledSeries},
		{"rollup-empty", testCheckLabeledSeries},
		{"put-outage-error", testCheckLabeledSeries},
		{"retain-error", testCheckLabeledSeries},
		{"retain-noop", testCheckLabeledSeries},
		{"query-samples-wrong", testCheckLabeledSeries},
		{"list-outages-wrong", testCheckLabeledSeries},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.sabotage, func(t *testing.T) {
			s := newFakeStore(tc.sabotage)
			expectHelperFail(t, func(tb testing.TB) {
				tc.helper(tb, s)
			})
		})
	}
}

func TestAssertRollupRejectsMismatch(t *testing.T) {
	start := at(17, 15, 0)
	expectHelperFail(t, func(tb testing.TB) {
		assertRollup(tb, storage.Rollup{Start: start, End: start.Add(time.Minute), Min: 1, Avg: 1, Max: 1, Count: 1},
			start, start.Add(5*time.Minute), 1, 1, 1, 1)
	})
}

func TestCloseStoreReportsError(t *testing.T) {
	stub := &stubTB{TB: t}
	closeStore(stub, newFakeStore("close-error"))
	if !stub.failed {
		t.Fatal("close error was ignored")
	}
}

func TestErrString(t *testing.T) {
	if errString("stop").Error() != "stop" {
		t.Fatal(errString("stop").Error())
	}
}
