// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"reflect"
	"testing"
)

func TestTargetSections(t *testing.T) {
	cases := []struct {
		name string
		in   sectionInput
		want []sectionChoice
	}{
		{
			name: "ping-only",
			in:   sectionInput{Pinged: true},
			want: []sectionChoice{{Kind: sectionPing}},
		},
		{
			name: "snmp and traps",
			in:   sectionInput{Pinged: true, SNMP: true, TrapListener: true},
			want: []sectionChoice{{Kind: sectionPing}, {Kind: sectionSNMP}, {Kind: sectionTraps}},
		},
		{
			name: "stored traps without snmp",
			in:   sectionInput{Pinged: true, TrapListener: true, StoredTraps: true},
			want: []sectionChoice{{Kind: sectionPing}, {Kind: sectionTraps}},
		},
		{
			name: "listener off hides traps",
			in:   sectionInput{Pinged: true, SNMP: true, TrapListener: false, StoredTraps: true},
			want: []sectionChoice{{Kind: sectionPing}, {Kind: sectionSNMP}},
		},
		{
			name: "check-only",
			in: sectionInput{
				Pinged: false,
				Checks: []namedCheck{{Name: "wiki", Kind: "http"}, {Name: "resolver", Kind: "dns"}},
			},
			want: []sectionChoice{
				{Kind: sectionCheck, CheckName: "wiki", CheckKind: "http", CheckID: "wiki"},
				{Kind: sectionCheck, CheckName: "resolver", CheckKind: "dns", CheckID: "resolver"},
			},
		},
		{
			name: "ssh and smart",
			in:   sectionInput{Pinged: true, SSH: true, SMART: true},
			want: []sectionChoice{{Kind: sectionPing}, {Kind: sectionSSH}, {Kind: sectionSMART}},
		},
		{
			name: "smart without ssh key stays off",
			in:   sectionInput{Pinged: true, SMART: true},
			want: []sectionChoice{{Kind: sectionPing}},
		},
		{
			name: "full entry",
			in: sectionInput{
				Pinged: true, SNMP: true, SSH: true, SMART: true, TrapListener: true,
				Checks: []namedCheck{{Name: "admin", Kind: "http"}},
			},
			want: []sectionChoice{
				{Kind: sectionPing},
				{Kind: sectionSNMP},
				{Kind: sectionTraps},
				{Kind: sectionSSH},
				{Kind: sectionSMART},
				{Kind: sectionCheck, CheckName: "admin", CheckKind: "http", CheckID: "admin"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := targetSections(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v want %#v", got, tc.want)
			}
		})
	}
}
