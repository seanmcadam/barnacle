// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package model_test

import (
	"testing"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestSameSeriesLabelMismatch(t *testing.T) {
	a := model.Series{Name: "loss", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	b := model.Series{Name: "loss", Labels: []model.Label{{Name: "host", Value: "nas"}}}
	if model.SameSeries(a, b) {
		t.Fatal("different label values matched")
	}
	c := model.Series{Name: "loss", Labels: []model.Label{{Name: "target", Value: "pi"}}}
	if model.SameSeries(a, c) {
		t.Fatal("different label names matched")
	}
}
