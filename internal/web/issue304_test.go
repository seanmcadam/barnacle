// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestResolveFailSamplesStayVisible(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.resolve = func(context.Context, string) (string, error) {
		return "", errors.New("no such host")
	}
	f.cfg.SetCheck(config.Check{
		Name: "lookup", Kind: config.KindDNS, Server: "dns.example",
		Query: "example.test", Type: "A", Timeout: "5s", DownAfter: 1, UpAfter: 1,
	})
	err := f.store.AppendSamples(context.Background(), []model.Sample{
		{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "lookup"}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: now, Value: 0},
		{Series: model.Series{Name: model.MetricProbeFail, Labels: []model.Label{{Name: model.LabelTarget, Value: "lookup"}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: now, Value: 1},
		{Series: model.Series{Name: model.MetricDNSLookup, Labels: []model.Label{{Name: model.LabelTarget, Value: ""}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: now, Value: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := f.handler(t)
	body := mustOK(t, h, "/device/lookup")
	if !strings.Contains(body, ">fail<") {
		t.Fatalf("resolve-fail check page missed samples\n%s", body)
	}
	if strings.Contains(body, `target=""`) {
		t.Fatalf("empty target leaked\n%s", body)
	}

	prom := mustOK(t, h, `/api/v1/series?match[]=dns_lookup_ms`)
	if strings.Contains(prom, `"target":""`) || strings.Contains(prom, `"target": ""`) {
		t.Fatalf("prometheus listed empty target\n%s", prom)
	}
}
