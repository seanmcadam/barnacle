// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestGrafanaFile(t *testing.T) {
	t.Run("grafana file: ranges are 6h, 1d, 7d, 30d, and 1y; inbound is an area; outbound is a line; legend has max, avg, and current", func(t *testing.T) {
		data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "grafana", "dashboards", "traffic.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			UID    string `json:"uid"`
			Panels []struct {
				ID          int    `json:"id"`
				Title       string `json:"title"`
				Description string `json:"description"`
				TimeFrom    string `json:"timeFrom"`
				FieldConfig struct {
					Overrides []struct {
						Matcher struct {
							Options string `json:"options"`
						} `json:"matcher"`
						Properties []struct {
							ID    string `json:"id"`
							Value any    `json:"value"`
						} `json:"properties"`
					} `json:"overrides"`
				} `json:"fieldConfig"`
				Options struct {
					Legend struct {
						Calcs []string `json:"calcs"`
					} `json:"legend"`
				} `json:"options"`
			} `json:"panels"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.UID != "barnacle" || len(doc.Panels) != 10 {
			t.Fatalf("dashboard %+v panels %d", doc.UID, len(doc.Panels))
		}
		byID := map[int]int{}
		for i, panel := range doc.Panels {
			byID[panel.ID] = i
		}
		want := []string{"6h", "1d", "7d", "30d", "1y"}
		for _, span := range want {
			bwIdx, ok := byID[panelID("bandwidth", span)]
			if !ok {
				t.Fatalf("missing bandwidth panel for %s", span)
			}
			upIdx, ok := byID[panelID("uplink", span)]
			if !ok {
				t.Fatalf("missing uplink panel for %s", span)
			}
			bw := doc.Panels[bwIdx]
			up := doc.Panels[upIdx]
			if bw.TimeFrom != span {
				t.Fatalf("bandwidth %s = id %d time %s", span, bw.ID, bw.TimeFrom)
			}
			if up.TimeFrom != span {
				t.Fatalf("uplink %s = id %d time %s", span, up.ID, up.TimeFrom)
			}
			if !hasCalc(bw.Options.Legend.Calcs, "max") || !hasCalc(bw.Options.Legend.Calcs, "mean") || !hasCalc(bw.Options.Legend.Calcs, "lastNotNull") {
				t.Fatalf("legend %v", bw.Options.Legend.Calcs)
			}
			if !strings.Contains(bw.Description, "avg") || !strings.Contains(bw.Description, "current") {
				t.Fatalf("description %q", bw.Description)
			}
			inFill, inStyle := override(t, bw.FieldConfig.Overrides, " in$")
			outFill, outStyle := override(t, bw.FieldConfig.Overrides, " out$")
			if inFill <= 0 || inStyle != "line" {
				t.Fatalf("inbound fill %v style %s", inFill, inStyle)
			}
			if outFill != 0 || outStyle != "line" {
				t.Fatalf("outbound fill %v style %s", outFill, outStyle)
			}
		}
	})
}

func TestGrafanaTimeInterval(t *testing.T) {
	t.Run("grafana file: datasource timeInterval matches the 30s poll", func(t *testing.T) {
		root := filepath.Join("..", "..", "deploy", "grafana")
		var found int
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".yaml", ".yml":
			default:
				return nil
			}
			for _, value := range timeIntervalValues(t, path) {
				found++
				if value != config.DefaultInterval {
					t.Fatalf("%s timeInterval %q, want %s", path, value, config.DefaultInterval)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if found != 1 {
			t.Fatalf("timeInterval entries in deploy/grafana: %d", found)
		}
		dev := timeIntervalValues(t, filepath.Join("..", "..", "scripts", "dev.sh"))
		if len(dev) != 1 || dev[0] != config.DefaultInterval {
			t.Fatalf("dev.sh timeInterval %v, want %s", dev, config.DefaultInterval)
		}
	})
}

func timeIntervalValues(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") || !strings.HasPrefix(trim, "timeInterval:") {
			continue
		}
		got = append(got, strings.TrimSpace(strings.TrimPrefix(trim, "timeInterval:")))
	}
	return got
}

func hasCalc(calcs []string, want string) bool {
	for _, c := range calcs {
		if c == want {
			return true
		}
	}
	return false
}

func override(t *testing.T, overrides []struct {
	Matcher struct {
		Options string `json:"options"`
	} `json:"matcher"`
	Properties []struct {
		ID    string `json:"id"`
		Value any    `json:"value"`
	} `json:"properties"`
}, options string) (float64, string) {
	t.Helper()
	for _, item := range overrides {
		if item.Matcher.Options != options {
			continue
		}
		var fill float64
		style := ""
		for _, prop := range item.Properties {
			switch prop.ID {
			case "custom.fillOpacity":
				fill, _ = prop.Value.(float64)
			case "custom.drawStyle":
				style, _ = prop.Value.(string)
			}
		}
		return fill, style
	}
	t.Fatalf("missing override %s", options)
	return 0, ""
}
