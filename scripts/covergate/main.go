// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Command covergate fails when total statement coverage from
// go tool cover -func is below a minimum.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

var exit = os.Exit

func main() {
	exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("covergate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "coverage.out", "Go coverage profile")
	minStr := fs.String("min", "88.0", "minimum total coverage percent")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := gate(*profile, *minStr, coverFunc, stderr); err != nil {
		if _, werr := fmt.Fprintf(stderr, "coverage.sh: %s\n", err); werr != nil {
			return 1
		}
		return 1
	}
	return 0
}

func coverFunc(profile string) (string, error) {
	out, err := exec.Command("go", "tool", "cover", "-func="+profile).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go tool cover -func: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func gate(profile, minStr string, cover func(string) (string, error), stderr io.Writer) error {
	min, err := parseMin(minStr)
	if err != nil {
		return err
	}
	if _, err := os.Stat(profile); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%s is missing", profile)
		}
		return fmt.Errorf("%s: %w", profile, err)
	}
	out, err := cover(profile)
	if err != nil {
		return err
	}
	actual, err := parseTotal(out)
	if err != nil {
		return err
	}
	if err := check(actual, min); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stderr, "coverage.sh: total coverage %.1f%% meets minimum %.1f%%\n", actual, min); err != nil {
		return err
	}
	return nil
}

func parseMin(s string) (float64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("COVERAGE_MIN is empty")
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("COVERAGE_MIN %q is not a number", s)
	}
	return v, nil
}

func parseTotal(funcOutput string) (float64, error) {
	var totalLine string
	for _, line := range strings.Split(funcOutput, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "total:") {
			totalLine = strings.TrimSpace(line)
		}
	}
	if totalLine == "" {
		return 0, fmt.Errorf("go tool cover -func output has no total line")
	}
	fields := strings.Fields(totalLine)
	raw := strings.TrimSuffix(fields[len(fields)-1], "%")
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, fmt.Errorf("garbled total line %q", totalLine)
	}
	return v, nil
}

func check(actual, min float64) error {
	if actual < min {
		return fmt.Errorf("total coverage %.1f%% is below minimum %.1f%%", actual, min)
	}
	return nil
}
