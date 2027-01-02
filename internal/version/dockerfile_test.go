// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package version_test

import (
	"os"
	"strings"
	"testing"
)

func TestDockerfileVersionDefault(t *testing.T) {
	data, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ARG VERSION=dev") {
		t.Fatal("Dockerfile ARG VERSION must default to dev")
	}
}
