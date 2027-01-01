// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"testing"
	"time"
)

func TestIssue297ParseLeftovers(t *testing.T) {
	id := DeviceIdentity{}
	if !matchGenericOS(&id, "linux host pfsense") {
		t.Fatal("appliance descr missed")
	}
	_ = IdentifyDevice(IdentityFacts{SysDescr: "linux appliance synology diskstation"})

	hp := hpFromDescr("hp switch", "HP 1234 switch")
	if hp.Vendor != "HP" {
		t.Fatalf("hp %+v", hp)
	}

	if _, ok := CPUPercent(CPU{}, CPU{}); ok {
		t.Fatal("empty cpu accepted")
	}

	if _, _, err := ParseSmartVersion([]byte("smartctl 999999999999999999999999 0")); err == nil {
		t.Fatal("overflow smart version accepted")
	}

	var zero time.Time
	if _, err := ParseSyslog([]byte("<13>Jan  1 00:00:00 host msg"), zero); err != nil {
		t.Fatal(err)
	}

	if _, err := skipSDElement(nil); err == nil {
		t.Fatal("empty sd accepted")
	}
	if _, err := skipParam([]byte("x"), 0); err == nil {
		t.Fatal("bad param accepted")
	}
}
