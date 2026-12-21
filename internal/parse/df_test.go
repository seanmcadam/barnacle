// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"strings"
	"testing"
)

func TestParseDFBlockSize(t *testing.T) {
	warning := "df: /run/user/1000/gvfs: Transport endpoint is not connected\n"
	cases := []struct {
		name  string
		in    string
		size  uint64
		used  uint64
		avail uint64
		mount string
	}{
		{
			name:  "1024-byte blocks",
			in:    "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n",
			size:  1024,
			used:  400,
			avail: 500,
			mount: "/",
		},
		{
			name:  "512-byte blocks",
			in:    "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk1s1 2000 800 1000 45% /\n",
			size:  512,
			used:  800,
			avail: 1000,
			mount: "/",
		},
		{
			name:  "1K-blocks header",
			in:    "Filesystem 1K-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n",
			size:  1024,
			used:  400,
			avail: 500,
			mount: "/",
		},
		{
			name:  "warning before a 512-byte table",
			in:    warning + "Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk1s1 2000 800 1000 45% /\n" + warning,
			size:  512,
			used:  800,
			avail: 1000,
			mount: "/",
		},
		{
			name:  "german posix header",
			in:    "Dateisystem 1024-Blöcke Benutzt Verfügbar Kapazität Eingehängt auf\n/dev/sda1 1000 400 500 45% /\n",
			size:  1024,
			used:  400,
			avail: 500,
			mount: "/",
		},
		{
			name:  "french posix header with a spaced filesystem label",
			in:    "Sys. de fichiers 1024-blocs Utilisé Disponible Capacité Monté sur\n/dev/sda1 1000 400 500 45% /\n",
			size:  1024,
			used:  400,
			avail: 500,
			mount: "/",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := ParseDF([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 {
				t.Fatalf("rows %d", len(rows))
			}
			row := rows[0]
			if row.BlockSize != tc.size || row.Used != tc.used || row.Available != tc.avail || row.Mount != tc.mount {
				t.Fatalf("%+v", row)
			}
		})
	}
}

func TestParseDFRejectsBadRows(t *testing.T) {
	warning := "df: /run/user/1000/gvfs: Transport endpoint is not connected\n"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "warning only",
			in:   warning,
			want: "no filesystems",
		},
		{
			name: "truncated row after a real filesystem",
			in:   "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\nnot-a-row\n",
			want: "not-a-row",
		},
		{
			name: "unknown block size",
			in:   "Filesystem blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n",
			want: "block size",
		},
		{
			name: "missing header",
			in:   "/dev/sda1 1000 400 500 45% /\n",
			want: "header",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := ParseDF([]byte(tc.in))
			if err == nil || len(rows) != 0 {
				t.Fatalf("rows %+v err %v", rows, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v", err)
			}
		})
	}
}
