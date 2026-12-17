// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"strconv"
	"testing"
)

func TestATATemperatureFallback(t *testing.T) {
	t.Run("a packed attribute 194 raw value is the low byte, not the 48-bit word", func(t *testing.T) {
		// tempminmax bytes [current, 0, min, 0, max, 0] = [35, 0, 20, 0, 55, 0].
		const packed35 = 236224512035
		if packed35&0xff != 35 {
			t.Fatalf("fixture low byte %d", packed35&0xff)
		}
		disk := mustParseSmart(t, ataTempJSON(packed35, ""))
		if !disk.TemperatureKnown || disk.Temperature != 35 {
			t.Fatalf("packed %+v", disk)
		}
		// 24662507567 is 0x5BE00002F. Its low byte is 47, not 35.
		// The packed word itself must not be stored as Celsius.
		const issueRaw = 24662507567
		if issueRaw&0xff != 47 {
			t.Fatalf("issue low byte %d", issueRaw&0xff)
		}
		disk = mustParseSmart(t, ataTempJSON(issueRaw, ""))
		if !disk.TemperatureKnown || disk.Temperature != 47 {
			t.Fatalf("issue raw %+v", disk)
		}
		disk = mustParseSmart(t, ataTempJSON(issueRaw, "47 (Min/Max 0/5)"))
		if disk.Temperature != 47 {
			t.Fatalf("decoded string %+v", disk.Temperature)
		}
	})

	t.Run("raw.string supplies the decoded Celsius reading", func(t *testing.T) {
		disk := mustParseSmart(t, ataTempJSON(236224512035, "35 (Min/Max 20/55)"))
		if disk.Temperature != 35 {
			t.Fatalf("annotated %+v", disk.Temperature)
		}
		// temp10x: the raw word is ten times Celsius. The low byte (94)
		// is not the temperature; smartctl's string is.
		disk = mustParseSmart(t, ataTempJSON(350, "35.0"))
		if disk.Temperature != 35 {
			t.Fatalf("temp10x %+v", disk.Temperature)
		}
		disk = mustParseSmart(t, ataTempJSON(24662507567, "35 (Min/Max 22/48)"))
		if disk.Temperature != 35 {
			t.Fatalf("string over packed word %+v", disk.Temperature)
		}
	})

	t.Run("an unpacked attribute 194 value stays the Celsius reading", func(t *testing.T) {
		for _, n := range []int64{0, 35, 42, 100, 255} {
			disk := mustParseSmart(t, ataTempJSON(n, ""))
			if !disk.TemperatureKnown || disk.Temperature != float64(n) {
				t.Fatalf("bare %d -> %+v", n, disk.Temperature)
			}
			disk = mustParseSmart(t, ataTempJSON(n, strconv.FormatInt(n, 10)))
			if disk.Temperature != float64(n) {
				t.Fatalf("string %d -> %+v", n, disk.Temperature)
			}
		}
	})

	t.Run("a top-level temperature object wins over attribute 194", func(t *testing.T) {
		body := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"temperature":{"current":31},` +
			`"ata_smart_attributes":{"table":[{"id":194,"raw":{"value":236224512035,"string":"35 (Min/Max 20/55)"}}]}}`)
		disk := mustParseSmart(t, body)
		if disk.Temperature != 31 {
			t.Fatalf("top-level %+v", disk.Temperature)
		}
	})

	t.Run("other attributes keep the full raw value", func(t *testing.T) {
		body := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_attributes":{"table":[` +
			`{"id":5,"raw":{"value":24662507567,"string":"24662507567"}},` +
			`{"id":194,"raw":{"value":24662507567}}]}}`)
		disk := mustParseSmart(t, body)
		if !disk.ReallocatedKnown || disk.Reallocated != 24662507567 {
			t.Fatalf("reallocated %+v", disk.Reallocated)
		}
		if disk.Temperature != 47 {
			t.Fatalf("temperature %+v", disk.Temperature)
		}
	})
}

func TestSelfTestInProgress(t *testing.T) {
	t.Run("an in-progress ATA self-test is not a failure", func(t *testing.T) {
		disk := mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":15,"string":"Self-test routine in progress"}}`))
		if disk.SelfTestKnown || disk.SelfTestPass {
			t.Fatalf("in progress %+v", disk)
		}
		disk = mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":15,"string":"Self-test routine in progress","passed":false}}`))
		if disk.SelfTestKnown {
			t.Fatalf("passed false still in progress %+v", disk)
		}
		disk = mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":249,"string":"Self-test routine in progress","remaining_percent":90}}`))
		if disk.SelfTestKnown {
			t.Fatalf("execution status %+v", disk)
		}
	})

	t.Run("the newest completed self-test is kept when a later test is in progress", func(t *testing.T) {
		disk := mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":15,"string":"Self-test routine in progress"}},`+
				`{"status":{"value":0,"string":"Completed without error","passed":true}}`))
		if !disk.SelfTestKnown || !disk.SelfTestPass {
			t.Fatalf("older pass %+v", disk)
		}
		disk = mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":15,"string":"Self-test routine in progress"}},`+
				`{"status":{"value":7,"string":"Completed: read failure","passed":false}}`))
		if !disk.SelfTestKnown || disk.SelfTestPass {
			t.Fatalf("older failure %+v", disk)
		}
	})

	t.Run("a completed failure still fails and a completed pass still passes", func(t *testing.T) {
		disk := mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":7,"string":"Completed: read failure","passed":false}}`))
		if !disk.SelfTestKnown || disk.SelfTestPass {
			t.Fatalf("read failure %+v", disk)
		}
		disk = mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":1,"string":"Aborted by host"}}`))
		if !disk.SelfTestKnown || disk.SelfTestPass {
			t.Fatalf("aborted %+v", disk)
		}
		disk = mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":0,"string":"Completed without error"}}`))
		if !disk.SelfTestKnown || !disk.SelfTestPass {
			t.Fatalf("without error %+v", disk)
		}
		disk = mustParseSmart(t, ataSelfTestJSON(
			`{"status":{"value":7,"string":"Completed: read failure"}},`+
				`{"status":{"value":0,"string":"Completed without error","passed":true}}`))
		if !disk.SelfTestKnown || disk.SelfTestPass {
			t.Fatalf("newest failure %+v", disk)
		}
	})

	t.Run("an in-progress NVMe self-test is not a failure", func(t *testing.T) {
		body := []byte(`{"device":{"name":"/dev/nvme0","type":"nvme"},"nvme_self_test_log":{"table":[` +
			`{"self_test_result":{"value":15,"string":"Self-test in progress"}}]}}`)
		disk := mustParseSmart(t, body)
		if disk.SelfTestKnown {
			t.Fatalf("nvme in progress %+v", disk)
		}
		body = []byte(`{"device":{"name":"/dev/nvme0","type":"nvme"},"nvme_self_test_log":{"table":[` +
			`{"self_test_result":{"value":15,"string":"Self-test in progress"}},` +
			`{"self_test_result":{"value":0,"string":"Completed without error","passed":true}}]}}`)
		disk = mustParseSmart(t, body)
		if !disk.SelfTestKnown || !disk.SelfTestPass {
			t.Fatalf("nvme older pass %+v", disk)
		}
	})
}

func ataTempJSON(raw int64, text string) []byte {
	rawJSON := `{"value":` + strconv.FormatInt(raw, 10)
	if text != "" {
		rawJSON += `,"string":` + strconv.Quote(text)
	}
	rawJSON += `}`
	return []byte(`{"device":{"name":"/dev/sda","type":"ata"},"ata_smart_attributes":{"table":[{"id":194,"raw":` + rawJSON + `}]}}`)
}

func ataSelfTestJSON(rows string) []byte {
	return []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true},"ata_smart_self_test_log":{"standard":{"table":[` + rows + `]}}}`)
}

func mustParseSmart(t *testing.T, body []byte) Disk {
	t.Helper()
	disk, err := ParseSmartctl(body)
	if err != nil {
		t.Fatal(err)
	}
	return disk
}
