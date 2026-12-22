// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestConfigDocExamples(t *testing.T) {
	doc := readConfigDoc(t)
	examples := completeConfigExamples(doc)
	if len(examples) < 2 {
		t.Fatalf("docs/config.md has %d complete-config examples, want at least the minimal and complete files", len(examples))
	}
	for i, raw := range examples {
		cfg, err := Unmarshal([]byte(raw))
		if err != nil {
			t.Fatalf("complete example %d: load: %v\n%s", i+1, err, raw)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("complete example %d: validate: %v\n%s", i+1, err, raw)
		}
	}
}

func TestConfigDocMentionsJSONFields(t *testing.T) {
	doc := readConfigDoc(t)
	fields := map[string]struct{}{}
	collectJSONFields(reflect.TypeOf(Config{}), fields)
	collectJSONFields(reflect.TypeOf(legacyConfig{}), fields)
	for _, name := range []string{
		"address", "dependsOn", "downAfter", "uplinkMetrics",
		"kind", "liveness", "followRedirects", "certDays",
		"community", "retries", "interfaces", "bandwidth",
		"keyId", "hostKey", "warnAck", "smart",
		"sourceIp", "statusInterval", "historyInterval", "mapInterval",
		"selectedGroup", "groups", "order", "series", "interface", "check",
		"severity", "facility", "oid", "message",
		"passwordHash", "privateKey", "inlineAck",
	} {
		if _, ok := fields[name]; !ok {
			t.Fatalf("collectJSONFields missed nested field %q", name)
		}
	}
	var missing []string
	for name := range fields {
		if !strings.Contains(doc, "`"+name+"`") {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("docs/config.md does not mention json fields: %s", strings.Join(missing, ", "))
	}
}

func readConfigDoc(t *testing.T) string {
	t.Helper()
	path := filepath.Join("..", "..", "docs", "config.md")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func completeConfigExamples(doc string) []string {
	marker := "<!-- complete-config -->"
	fence := regexp.MustCompile("(?s)```json\\n(.*?)```")
	var out []string
	rest := doc
	for {
		i := strings.Index(rest, marker)
		if i < 0 {
			return out
		}
		rest = rest[i+len(marker):]
		match := fence.FindStringSubmatch(rest)
		if match == nil {
			return out
		}
		out = append(out, match[1])
		rest = rest[strings.Index(rest, match[0])+len(match[0]):]
	}
}

func collectJSONFields(typ reflect.Type, out map[string]struct{}) {
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array || typ.Kind() == reflect.Map {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := field.Tag.Get("json")
		if tag == "" || tag == "-" {
			collectJSONFields(field.Type, out)
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name != "" {
			out[name] = struct{}{}
		}
		collectJSONFields(field.Type, out)
	}
}
