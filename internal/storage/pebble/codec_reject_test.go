// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestKeyCodecRejects(t *testing.T) {
	if _, err := decodeU64([]byte{1}); err == nil {
		t.Fatal("short u64 decoded")
	}
	tooLong := strings.Repeat("x", maxString+1)
	if _, err := appendStr(nil, tooLong); err == nil {
		t.Fatal("oversized string appended")
	}
	if _, _, err := readStr(nil); err == nil {
		t.Fatal("empty string decoded")
	}
	if _, _, err := readStr([]byte{0x80}); err == nil {
		t.Fatal("truncated uvarint decoded")
	}
	if _, _, err := readStr([]byte{0x05, 'a'}); err == nil {
		t.Fatal("short string payload decoded")
	}
	oversize := binary.AppendUvarint(nil, uint64(maxString)+1)
	if _, _, err := readStr(oversize); err == nil {
		t.Fatal("oversized string length decoded")
	}

	if _, err := seriesBody(model.Series{Name: tooLong}); err == nil {
		t.Fatal("oversized series name encoded")
	}
	labels := make([]model.Label, maxLabels+1)
	if _, err := seriesBody(model.Series{Name: "n", Labels: labels}); err == nil {
		t.Fatal("too many labels encoded")
	}
	if _, err := seriesBody(model.Series{Name: "n", Labels: []model.Label{{Name: tooLong}}}); err == nil {
		t.Fatal("oversized label name encoded")
	}
	if _, err := seriesBody(model.Series{Name: "n", Labels: []model.Label{{Name: "a", Value: tooLong}}}); err == nil {
		t.Fatal("oversized label value encoded")
	}
	if _, err := parseSeriesBody(nil); err == nil {
		t.Fatal("empty series body parsed")
	}
	if _, err := parseSeriesBody([]byte{0x01, 'n', 0x80}); err == nil {
		t.Fatal("truncated label count parsed")
	}
	tooMany := append([]byte{0x01, 'n'}, binary.AppendUvarint(nil, uint64(maxLabels)+1)...)
	if _, err := parseSeriesBody(tooMany); err == nil {
		t.Fatal("too many labels parsed")
	}
	missingLabel := []byte{0x01, 'n', 0x01}
	if _, err := parseSeriesBody(missingLabel); err == nil {
		t.Fatal("missing label name parsed")
	}
	missingValue := []byte{0x01, 'n', 0x01, 0x01, 'a'}
	if _, err := parseSeriesBody(missingValue); err == nil {
		t.Fatal("missing label value parsed")
	}
	extra := []byte{0x01, 'n', 0x00, 0x00}
	if _, err := parseSeriesBody(extra); err == nil {
		t.Fatal("series body with trailing bytes parsed")
	}
	if _, err := parseSeriesIndexKey(nil); err == nil {
		t.Fatal("empty series index key parsed")
	}
	if _, err := parseSeriesIndexKey([]byte{prefixSample, 0x00}); err == nil {
		t.Fatal("wrong series index prefix parsed")
	}
	if _, err := parseSeriesRevKey([]byte{prefixSeriesID}); err == nil {
		t.Fatal("short series reverse key parsed")
	}
	if _, err := seriesIndexKey(model.Series{Name: tooLong}); err == nil {
		t.Fatal("oversized series index key encoded")
	}

	if _, _, _, err := parseRollupKey([]byte{prefixRollup5m}); err == nil {
		t.Fatal("short rollup key parsed")
	}
	badKind := rollupKey(prefixSample, 1, 2)
	if _, _, _, err := parseRollupKey(badKind); err == nil {
		t.Fatal("wrong rollup kind parsed")
	}
	if _, _, err := parseIDTime(prefixSample, []byte{prefixRollup5m, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2}); err == nil {
		t.Fatal("mismatched id-time kind parsed")
	}

	if _, err := trapIndexKey(tooLong, 1, 1); err == nil {
		t.Fatal("oversized trap source encoded")
	}
	if _, _, _, err := parseTrapIndexKey(nil); err == nil {
		t.Fatal("empty trap index key parsed")
	}
	if _, _, _, err := parseTrapIndexKey([]byte{prefixTrap, 0x00}); err == nil {
		t.Fatal("wrong trap index prefix parsed")
	}
	if _, _, _, err := parseTrapIndexKey([]byte{prefixTrapIdx, 0x00}); err == nil {
		t.Fatal("short trap index key parsed")
	}

	if _, err := logIndexKey(tooLong, 3, 1, 1); err == nil {
		t.Fatal("oversized log host encoded")
	}
	if _, err := logIndexPrefix(tooLong, 3); err == nil {
		t.Fatal("oversized log host prefix encoded")
	}
	if _, _, _, _, err := parseLogIndexKey(nil); err == nil {
		t.Fatal("empty log index key parsed")
	}
	if _, _, _, _, err := parseLogIndexKey([]byte{prefixLog, 0x00}); err == nil {
		t.Fatal("wrong log index prefix parsed")
	}
	if _, _, _, _, err := parseLogIndexKey([]byte{prefixLogIdx, 0x00}); err == nil {
		t.Fatal("short log index key parsed")
	}
	good, err := logIndexKey("pi", 3, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := parseLogIndexKey(append(append([]byte(nil), good...), 0x00)); err == nil {
		t.Fatal("long log index key parsed")
	}

	if _, err := outageKey(tooLong, 1); err == nil {
		t.Fatal("oversized outage target encoded")
	}
	if _, err := outagePrefix(tooLong, ""); err == nil {
		t.Fatal("oversized outage ip encoded")
	}
	if _, err := outagePrefix("pi", tooLong); err == nil {
		t.Fatal("oversized outage iface encoded")
	}
	if _, _, err := parseOutageKey(nil); err == nil {
		t.Fatal("empty outage key parsed")
	}
	if _, _, err := parseOutageKey([]byte{prefixLog, 0x00}); err == nil {
		t.Fatal("wrong outage prefix parsed")
	}
	if _, _, err := parseOutageKey([]byte{prefixOutage, 0x01, 'p'}); err == nil {
		t.Fatal("truncated outage key parsed")
	}
	if _, _, err := parseOutageKey([]byte{prefixOutage, 0x00, 0x00}); err == nil {
		t.Fatal("short outage timestamp parsed")
	}

	if _, err := blobKey(tooLong, "map", 1); err == nil {
		t.Fatal("oversized blob target encoded")
	}
	if _, err := blobKey("dish", tooLong, 1); err == nil {
		t.Fatal("oversized blob kind encoded")
	}
	if _, err := blobPrefix(tooLong, "map"); err == nil {
		t.Fatal("oversized blob prefix target encoded")
	}
	if _, err := blobPrefix("dish", tooLong); err == nil {
		t.Fatal("oversized blob prefix kind encoded")
	}
	if _, _, _, err := parseBlobKey(nil); err == nil {
		t.Fatal("empty blob key parsed")
	}
	if _, _, _, err := parseBlobKey([]byte{prefixLog, 0x00}); err == nil {
		t.Fatal("wrong blob prefix parsed")
	}
	if _, _, _, err := parseBlobKey([]byte{prefixBlob, 0x01, 'd'}); err == nil {
		t.Fatal("truncated blob key parsed")
	}
	if _, _, _, err := parseBlobKey([]byte{prefixBlob, 0x00, 0x00}); err == nil {
		t.Fatal("short blob timestamp parsed")
	}

	if _, err := targetMetaKey(tooLong); err == nil {
		t.Fatal("oversized metadata key encoded")
	}
	if _, _, err := parseTimeSeq(prefixLog, []byte{prefixAlert}); err == nil {
		t.Fatal("short time-seq key parsed")
	}
	if _, _, err := parseLogKey([]byte{prefixLog}); err == nil {
		t.Fatal("short log key parsed")
	}

	if prefixSuccessor([]byte{0xff, 0xff}) != nil {
		t.Fatal("all-ones prefix had a successor")
	}
	if prefixSuccessor([]byte{0x01, 0xff}) == nil {
		t.Fatal("prefix successor dropped a carry incorrectly")
	}

	defer func() {
		if recover() == nil {
			t.Fatal("alignDown accepted a non-positive width")
		}
	}()
	_ = alignDown(1, 0)
}

func TestValueCodecRejects(t *testing.T) {
	if _, _, _, _, err := decodeRollup([]byte{1}); err == nil {
		t.Fatal("short rollup decoded")
	}
	if _, _, _, _, err := decodeRollup(encodeRollup(1, 2, 3, 0)); err == nil {
		t.Fatal("zero-count rollup decoded")
	}

	tooLong := strings.Repeat("x", maxString+1)
	if _, err := encodeLog(model.LogEvent{Facility: math.MaxInt32 + 1}); err == nil {
		t.Fatal("out-of-range facility encoded")
	}
	if _, err := encodeLog(model.LogEvent{Severity: math.MaxInt32 + 1}); err == nil {
		t.Fatal("out-of-range severity encoded")
	}
	if _, err := encodeLog(model.LogEvent{Host: tooLong}); err == nil {
		t.Fatal("oversized host encoded")
	}
	if _, err := encodeLog(model.LogEvent{Host: "pi", Message: tooLong}); err == nil {
		t.Fatal("oversized message encoded")
	}
	if _, err := decodeLog([]byte{1}, time.Time{}); err == nil {
		t.Fatal("short log decoded")
	}
	if _, err := decodeLog([]byte{0, 0, 0, 1, 0, 0, 0, 3, 0x05, 'a'}, time.Time{}); err == nil {
		t.Fatal("truncated log host decoded")
	}
	logValue, err := encodeLog(model.LogEvent{Host: "pi", Facility: 1, Severity: 3, Message: "up"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeLog(append(append([]byte(nil), logValue...), 0x00), time.Time{}); err == nil {
		t.Fatal("log with trailing bytes decoded")
	}
	if _, err := decodeLog([]byte{0, 0, 0, 1, 0, 0, 0, 3, 0x02, 'p', 'i', 0x05, 'a'}, time.Time{}); err == nil {
		t.Fatal("truncated log message decoded")
	}

	if _, err := decodeOutageEnd([]byte{2}); err == nil {
		t.Fatal("unknown outage end decoded")
	}

	if _, err := encodeAlert(model.Alert{Target: tooLong}); err == nil {
		t.Fatal("oversized alert target encoded")
	}
	if _, err := encodeAlert(model.Alert{Target: "pi", Name: tooLong}); err == nil {
		t.Fatal("oversized alert name encoded")
	}
	if _, err := encodeAlert(model.Alert{Target: "pi", Name: "n", State: model.State(tooLong)}); err == nil {
		t.Fatal("oversized alert state encoded")
	}
	if _, err := encodeAlert(model.Alert{Target: "pi", Name: "n", Message: tooLong}); err == nil {
		t.Fatal("oversized alert message encoded")
	}
	if _, err := decodeAlert(nil, time.Time{}); err == nil {
		t.Fatal("empty alert decoded")
	}
	alertValue, err := encodeAlert(model.Alert{Target: "pi", Name: "n", State: model.StateWarn, Message: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAlert(alertValue[:1], time.Time{}); err == nil {
		t.Fatal("truncated alert decoded")
	}
	if _, err := decodeAlert(append(append([]byte(nil), alertValue...), 0x00), time.Time{}); err == nil {
		t.Fatal("alert with trailing bytes decoded")
	}
	// target ok, name missing
	if _, err := decodeAlert([]byte{0x02, 'p', 'i'}, time.Time{}); err == nil {
		t.Fatal("alert without a name decoded")
	}
	// target and name ok, state missing
	if _, err := decodeAlert([]byte{0x02, 'p', 'i', 0x01, 'n'}, time.Time{}); err == nil {
		t.Fatal("alert without a state decoded")
	}
	// target, name, state ok, message missing
	if _, err := decodeAlert([]byte{0x02, 'p', 'i', 0x01, 'n', 0x04, 'w', 'a', 'r', 'n'}, time.Time{}); err == nil {
		t.Fatal("alert without a message decoded")
	}

	if _, err := encodeTrap(model.TrapEvent{Source: tooLong}); err == nil {
		t.Fatal("oversized trap source encoded")
	}
	if _, err := encodeTrap(model.TrapEvent{Source: "192.0.2.1", OID: tooLong}); err == nil {
		t.Fatal("oversized trap oid encoded")
	}
	if _, err := encodeTrap(model.TrapEvent{Source: "192.0.2.1", OID: "1", Name: tooLong}); err == nil {
		t.Fatal("oversized trap name encoded")
	}
	if _, err := encodeTrap(model.TrapEvent{
		Source: "192.0.2.1", OID: "1", VarBinds: make([]model.VarBind, maxLabels+1),
	}); err == nil {
		t.Fatal("too many varbinds encoded")
	}
	if _, err := encodeTrap(model.TrapEvent{
		Source: "192.0.2.1", OID: "1", VarBinds: []model.VarBind{{OID: tooLong}},
	}); err == nil {
		t.Fatal("oversized varbind oid encoded")
	}
	if _, err := encodeTrap(model.TrapEvent{
		Source: "192.0.2.1", OID: "1", VarBinds: []model.VarBind{{OID: "1", Value: tooLong}},
	}); err == nil {
		t.Fatal("oversized varbind value encoded")
	}
	if _, err := decodeTrap(nil, time.Time{}); err == nil {
		t.Fatal("empty trap decoded")
	}
	trapValue, err := encodeTrap(model.TrapEvent{
		Source: "192.0.2.1", OID: "1.3.6", Name: "n",
		VarBinds: []model.VarBind{{OID: "1", Value: "2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTrap(trapValue[:2], time.Time{}); err == nil {
		t.Fatal("truncated trap decoded")
	}
	if _, err := decodeTrap(append(append([]byte(nil), trapValue...), 0x00), time.Time{}); err == nil {
		t.Fatal("trap with trailing bytes decoded")
	}
	if _, err := decodeTrap([]byte{0x01, 's'}, time.Time{}); err == nil {
		t.Fatal("trap without an oid decoded")
	}
	if _, err := decodeTrap([]byte{0x01, 's', 0x01, 'o'}, time.Time{}); err == nil {
		t.Fatal("trap without a name decoded")
	}
	if _, err := decodeTrap([]byte{0x01, 's', 0x01, 'o', 0x01, 'n', 0x80}, time.Time{}); err == nil {
		t.Fatal("trap with a truncated varbind count decoded")
	}
	tooManyBinds := []byte{0x01, 's', 0x01, 'o', 0x01, 'n'}
	tooManyBinds = append(tooManyBinds, binary.AppendUvarint(nil, uint64(maxLabels)+1)...)
	if _, err := decodeTrap(tooManyBinds, time.Time{}); err == nil {
		t.Fatal("trap with too many varbinds decoded")
	}
	missingBind := []byte{0x01, 's', 0x01, 'o', 0x01, 'n', 0x01}
	if _, err := decodeTrap(missingBind, time.Time{}); err == nil {
		t.Fatal("trap with a missing varbind oid decoded")
	}
	missingBindValue := []byte{0x01, 's', 0x01, 'o', 0x01, 'n', 0x01, 0x01, '1'}
	if _, err := decodeTrap(missingBindValue, time.Time{}); err == nil {
		t.Fatal("trap with a missing varbind value decoded")
	}

	if _, err := encodeTargetMeta(model.TargetMeta{Name: tooLong}); err == nil {
		t.Fatal("oversized metadata name encoded")
	}
	if _, err := decodeTargetMeta("192.0.2.1", nil); err == nil {
		t.Fatal("empty metadata decoded")
	}
	meta, err := encodeTargetMeta(model.TargetMeta{Name: "gw"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTargetMeta("192.0.2.1", append(append([]byte(nil), meta...), 0x00)); err == nil {
		t.Fatal("metadata with trailing bytes decoded")
	}
}

func TestChunkCodecRejects(t *testing.T) {
	if _, err := encodeChunk(make([]point, maxPoints+1)); err == nil {
		t.Fatal("oversized chunk encoded")
	}
	var w bitWriter
	if err := w.writeBits(1, -1); err == nil {
		t.Fatal("negative bit width written")
	}
	if err := w.writeBits(1, 65); err == nil {
		t.Fatal("65-bit width written")
	}
	var r bitReader
	if _, err := r.readBits(-1); err == nil {
		t.Fatal("negative bit width read")
	}
	if _, err := r.readBits(65); err == nil {
		t.Fatal("65-bit width read")
	}
	if _, err := r.readBit(); err == nil {
		t.Fatal("empty reader produced a bit")
	}

	// 12-bit delta-of-delta: first delta 1000, second delta 1400, dod 400.
	enc, err := encodeChunk([]point{{t: 0, v: 1}, {t: 1000, v: 2}, {t: 2400, v: 3}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeChunk(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !samePoints(got, []point{{t: 0, v: 1}, {t: 1000, v: 2}, {t: 2400, v: 3}}) {
		t.Fatalf("12-bit dod = %#v", got)
	}

	if _, err := decodeChunk([]byte(chunkMagic)); err == nil {
		t.Fatal("magic-only chunk decoded")
	}
	countOnly := append([]byte(chunkMagic), 0x02)
	if _, err := decodeChunk(countOnly); err == nil {
		t.Fatal("chunk without timestamps decoded")
	}
	emptyExtra := append([]byte(chunkMagic), 0x00, 0x01)
	if _, err := decodeChunk(emptyExtra); err == nil {
		t.Fatal("empty chunk with trailing bytes decoded")
	}
	tooMany := append([]byte(chunkMagic), binary.AppendUvarint(nil, uint64(maxPoints)+1)...)
	if _, err := decodeChunk(tooMany); err == nil {
		t.Fatal("chunk with too many points decoded")
	}
	badCount := append([]byte(chunkMagic), 0x80)
	if _, err := decodeChunk(badCount); err == nil {
		t.Fatal("chunk with a truncated count decoded")
	}

	// Two points, then cut the payload so DOD/XOR reads fail.
	two, err := encodeChunk([]point{{t: 1, v: 1}, {t: 2, v: 2}})
	if err != nil {
		t.Fatal(err)
	}
	header := len(chunkMagic) + 1 + 16
	if _, err := decodeChunk(two[:header]); err == nil {
		t.Fatal("chunk without compressed bits decoded")
	}
	if _, err := decodeChunk(append(append([]byte(nil), two...), 0xff)); err == nil {
		t.Fatal("chunk with leftover bits decoded")
	}

	// Decreasing timestamps after decode: craft a DOD that walks time backwards.
	backwards, err := encodeChunk([]point{{t: 10, v: 1}, {t: 20, v: 1}})
	if err != nil {
		t.Fatal(err)
	}
	// Replace the compressed tail with a 64-bit DOD of -20 so ts goes backwards.
	var bitsOut bitWriter
	if err := writeDOD(&bitsOut, -20); err != nil {
		t.Fatal(err)
	}
	lead, trail := uint8(0xff), uint8(0)
	if err := writeXOR(&bitsOut, 0, &lead, &trail); err != nil {
		t.Fatal(err)
	}
	crafted := append(append([]byte(nil), backwards[:header]...), bitsOut.bytes()...)
	if _, err := decodeChunk(crafted); err == nil {
		t.Fatal("backwards timestamps decoded")
	}

	r = bitReader{buf: []byte{0x00}}
	if dod, err := readDOD(&r); err != nil || dod != 0 {
		t.Fatalf("zero DOD = %d %v", dod, err)
	}
	r = bitReader{}
	if _, err := readDOD(&r); err == nil {
		t.Fatal("empty DOD decoded")
	}
	r = bitReader{buf: []byte{0x80}} // first bit 1, then EOF
	if _, err := readDOD(&r); err == nil {
		t.Fatal("truncated DOD prefix decoded")
	}

	lead, trail = 0xff, 0
	r = bitReader{buf: []byte{0x80}} // xor present, control bit missing? 0x80 is bit 1 then zeros
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("truncated XOR decoded")
	}
	lead, trail = 0xff, 0
	r = bitReader{buf: []byte{0x40}} // bit0=0? 0x40 is 01000000, first bit 0 -> xor 0
	if xor, err := readXOR(&r, &lead, &trail); err != nil || xor != 0 {
		t.Fatalf("zero xor = %d %v", xor, err)
	}

	// Reuse-window XOR without a previous lead/trail is corrupt.
	lead, trail = 0xff, 0
	r = bitReader{buf: []byte{0xc0}} // bits 11......
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR reuse without a window decoded")
	}

	if mergePoints(nil, nil) != nil {
		t.Fatal("empty merge was non-nil")
	}
}

func TestDeleteTimePrefixNoop(t *testing.T) {
	db := openTestDB(t)
	db.mu.Lock()
	defer db.mu.Unlock()
	b := db.pdb.NewBatch()
	defer func() { _ = b.Close() }()
	if err := deleteTimePrefix(b, prefixAlert, math.MinInt64); err != nil {
		t.Fatal(err)
	}
	if err := db.deleteExpiredIndexed(prefixLog, math.MinInt64, func([]byte, []byte) ([]byte, error) {
		t.Fatal("index callback ran for an empty range")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNextExpiredIndexAfterLastKey(t *testing.T) {
	db := openTestDB(t)
	db.mu.Lock()
	defer db.mu.Unlock()
	doomed, _, done, err := db.nextExpiredIndex(prefixLogIdx, 1, []byte{0xff, 0xff}, 8, func([]byte) (int64, error) {
		t.Fatal("parse ran after the last key")
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !done || len(doomed) != 0 {
		t.Fatalf("doomed=%d done=%v", len(doomed), done)
	}
}
