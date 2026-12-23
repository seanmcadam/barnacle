// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"testing"

	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestHTTPSSuggestionVerifiesTLS(t *testing.T) {
	tr := &fake.Transport{
		TCP: map[int]bool{443: true},
		Pages: map[string]probe.HTTPFacts{
			"https://192.0.2.10/": {Status: 200, CertOK: true, CertDays: 40},
		},
	}
	report := run(t, tr)
	tls := find(t, report, "http-https")
	if tls.Check == nil {
		t.Fatalf("missing https suggestion %+v", report.Suggestions)
	}
	if tls.Check.SkipVerify {
		t.Fatal("saved HTTPS suggestion skipped TLS verification")
	}
}
