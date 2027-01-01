// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseTotal(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		in      string
		want    float64
		wantErr string
	}{
		{
			name: "exactly 88.0",
			in:   "example.com/p/a.go:1:\tF\t100.0%\ntotal:\t\t\t(statements)\t\t88.0%\n",
			want: 88.0,
		},
		{
			name: "87.9",
			in:   "total:\t\t\t(statements)\t\t87.9%\n",
			want: 87.9,
		},
		{
			name: "100",
			in:   "total:\t\t\t(statements)\t\t100.0%\n",
			want: 100.0,
		},
		{
			name: "0",
			in:   "total:\t\t\t(statements)\t\t0.0%\n",
			want: 0,
		},
		{
			name:    "missing total line",
			in:      "example.com/p/a.go:1:\tF\t100.0%\n",
			wantErr: "no total line",
		},
		{
			name:    "garbled total line",
			in:      "total:\t\t\t(statements)\t\tnot-a-percent\n",
			wantErr: "garbled total line",
		},
		{
			name:    "total line with no percent",
			in:      "total:\n",
			wantErr: "garbled total line",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseTotal(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parseTotal() err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseTotal() err = %v", err)
			}
			if got != tc.want {
				t.Fatalf("parseTotal() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		actual  float64
		min     float64
		wantErr string
	}{
		{name: "exactly 88.0", actual: 88.0, min: 88.0},
		{name: "87.9", actual: 87.9, min: 88.0, wantErr: "87.9% is below minimum 88.0%"},
		{name: "100", actual: 100, min: 88.0},
		{name: "0", actual: 0, min: 88.0, wantErr: "0.0% is below minimum 88.0%"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := check(tc.actual, tc.min)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("check() err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("check() err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseMin(t *testing.T) {
	t.Parallel()
	got, err := parseMin(" 88.0 ")
	if err != nil || got != 88.0 {
		t.Fatalf("parseMin(88.0) = %v, %v", got, err)
	}
	if _, err := parseMin(""); err == nil {
		t.Fatal("parseMin(empty) succeeded")
	}
	if _, err := parseMin("nope"); err == nil {
		t.Fatal("parseMin(nope) succeeded")
	}
}

func TestGateMissingProfile(t *testing.T) {
	t.Parallel()
	err := gate(filepath.Join(t.TempDir(), "missing.out"), "88.0", coverFunc, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("gate() err = %v, want missing profile", err)
	}
}

func TestGateProfileStatError(t *testing.T) {
	t.Parallel()
	err := gate("/dev/null/coverage.out", "88.0", coverFunc, io.Discard)
	if err == nil || strings.Contains(err.Error(), "is missing") {
		t.Fatalf("gate() err = %v, want stat error", err)
	}
}

func TestGateTotals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		total   string
		min     string
		wantErr string
	}{
		{name: "exactly 88.0", total: "88.0", min: "88.0"},
		{name: "87.9", total: "87.9", min: "88.0", wantErr: "87.9% is below minimum 88.0%"},
		{name: "100", total: "100.0", min: "88.0"},
		{name: "0", total: "0.0", min: "88.0", wantErr: "0.0% is below minimum 88.0%"},
		{name: "missing total line", total: "", min: "88.0", wantErr: "no total line"},
		{name: "garbled total line", total: "nope", min: "88.0", wantErr: "garbled total line"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "coverage.out")
			if err := os.WriteFile(path, []byte("mode: set\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			cover := func(string) (string, error) {
				if tc.total == "" {
					return "example.com/p/a.go:1:\tF\t100.0%\n", nil
				}
				if tc.total == "nope" {
					return "total:\t\t\t(statements)\t\tnope\n", nil
				}
				return "total:\t\t\t(statements)\t\t" + tc.total + "%\n", nil
			}
			err := gate(path, tc.min, cover, io.Discard)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("gate() err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("gate() err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestGateRealProfiles(t *testing.T) {
	okPath := clockProfile(t, ".")
	lowPath := clockProfile(t, "^$")

	if err := gate(okPath, "88.0", coverFunc, io.Discard); err != nil {
		t.Fatalf("gate(100%%) err = %v", err)
	}
	err := gate(lowPath, "88.0", coverFunc, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "0.0% is below minimum 88.0%") {
		t.Fatalf("gate(0%%) err = %v, want below minimum", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.out")
	if err := os.WriteFile(bad, []byte("not a coverage profile\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = gate(bad, "88.0", coverFunc, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "go tool cover -func") {
		t.Fatalf("gate(invalid) err = %v, want cover error", err)
	}
}

func TestGateCoverError(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "coverage.out")
	if err := os.WriteFile(path, []byte("mode: set\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := gate(path, "88.0", func(string) (string, error) {
		return "", errors.New("cover failed")
	}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cover failed") {
		t.Fatalf("gate() err = %v, want cover failed", err)
	}
}

func TestRun(t *testing.T) {
	okPath := clockProfile(t, ".")
	lowPath := clockProfile(t, "^$")
	dir := t.TempDir()

	var stderr bytes.Buffer
	if code := run([]string{"-profile", okPath, "-min", "88.0"}, &stderr); code != 0 {
		t.Fatalf("run(ok) = %d, stderr %s", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-profile", lowPath, "-min", "88.0"}, &stderr); code != 1 {
		t.Fatalf("run(low) = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "0.0% is below minimum 88.0%") {
		t.Fatalf("run(low) stderr = %q", stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-profile", filepath.Join(dir, "missing.out")}, &stderr); code != 1 {
		t.Fatalf("run(missing) = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "is missing") {
		t.Fatalf("run(missing) stderr = %q", stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-unknown"}, &stderr); code != 2 {
		t.Fatalf("run(bad flag) = %d, want 2", code)
	}
}

func TestMainExit(t *testing.T) {
	oldArgs := os.Args
	oldExit := exit
	t.Cleanup(func() {
		os.Args = oldArgs
		exit = oldExit
	})
	os.Args = []string{"covergate", "-unknown"}
	var code int
	exit = func(c int) { code = c }
	main()
	if code != 2 {
		t.Fatalf("main() exit = %d, want 2", code)
	}
}

func TestCoverFuncMissingFile(t *testing.T) {
	t.Parallel()
	_, err := coverFunc(filepath.Join(t.TempDir(), "missing.out"))
	if err == nil {
		t.Fatal("coverFunc(missing) succeeded")
	}
}

func TestGateWriteError(t *testing.T) {
	okPath := clockProfile(t, ".")
	err := gate(okPath, "88.0", coverFunc, failWriter{})
	if err == nil || !strings.Contains(err.Error(), "write failed") {
		t.Fatalf("gate() err = %v, want write failed", err)
	}
}

func TestRunWriteError(t *testing.T) {
	lowPath := clockProfile(t, "^$")
	if code := run([]string{"-profile", lowPath, "-min", "88.0"}, failWriter{}); code != 1 {
		t.Fatalf("run(write error) = %d, want 1", code)
	}
}

func TestGateInvalidMin(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "coverage.out")
	if err := os.WriteFile(path, []byte("mode: set\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := gate(path, "nope", coverFunc, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "not a number") {
		t.Fatalf("gate() err = %v, want invalid min", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func clockProfile(t *testing.T, run string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "coverage.out")
	cmd := exec.Command("go", "test", "-covermode=atomic", "-coverprofile="+path, "-run", run, "github.com/seanmcadam/barnacle/internal/clock")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go test clock profile: %v\n%s", err, out)
	}
	return path
}
