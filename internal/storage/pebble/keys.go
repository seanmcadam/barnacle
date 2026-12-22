// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

// Key layout. The logical keys from ADR 0002 are:
//
//	series index: canonical metric name and labels -> series id
//	samples:      series_id|chunk_start -> Gorilla chunk
//	rollups:      5-minute and 1-hour buckets -> min, avg, max
//	logs:         ts|seq, plus a host|severity index
//	outages:      ip|iface|start
//	alerts:       ts|seq
//	traps:        ts|seq, plus a source|ts|seq index
//	blobs:        target|kind|ts
//	target meta:  canonical IP -> display name
//	schema:       meta name "schema"
//	trap index:   meta name "trapIndex" once the source index is built
//
// On disk each key is a kind byte plus fixed-width big-endian integers
// or length-prefixed strings, so iteration order matches time order and
// a label value may contain '|'. Decimal text would not sort.
// Device outages use an empty interface field so an IPv6 key cannot
// collide with an interface outage.

const (
	prefixMeta     = byte(0x01)
	prefixSeries   = byte(0x02)
	prefixSeriesID = byte(0x03)
	prefixSample   = byte(0x04)
	prefixRollup5m = byte(0x05)
	prefixRollup1h = byte(0x06)
	prefixLog      = byte(0x07)
	prefixLogIdx   = byte(0x08)
	prefixOutage   = byte(0x09)
	prefixAlert    = byte(0x0a)
	prefixTrap     = byte(0x0b)
	prefixBlob     = byte(0x0c)
	prefixTarget   = byte(0x0d)
	prefixTrapIdx  = byte(0x0e)

	metaSeries    = "series"
	metaLog       = "log"
	metaAlert     = "alert"
	metaTrap      = "trap"
	metaSchema    = "schema"
	metaTrapIndex = "trapIndex"

	// maxString is the longest name, label, host, or message stored in a key
	// or value. It keeps a corrupt length from allocating without bound.
	maxString = 1 << 20
	maxLabels = 1024
)

// chunkDuration is how long one sample window covers. It is an internal
// constant. Conformance tests check the samples in a chunk, not this value.
// A window may hold more than one Gorilla chunk when a series exceeds
// maxPoints; the first chunk is keyed by the window start and later
// chunks are keyed by the timestamp of their first point.
const chunkDuration = 2 * time.Hour

func chunkNanos() int64 { return int64(chunkDuration) }

func metaKey(name string) []byte {
	return append([]byte{prefixMeta}, name...)
}

func encodeU64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func decodeU64(b []byte) (uint64, error) {
	if len(b) != 8 {
		return 0, errCorrupt
	}
	return binary.BigEndian.Uint64(b), nil
}

func appendStr(dst []byte, s string) ([]byte, error) {
	if len(s) > maxString {
		return nil, errCorrupt
	}
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...), nil
}

func readStr(src []byte) (string, []byte, error) {
	n, k := binary.Uvarint(src)
	if k <= 0 {
		return "", nil, errCorrupt
	}
	src = src[k:]
	if n > uint64(len(src)) || n > maxString {
		return "", nil, errCorrupt
	}
	return string(src[:n]), src[n:], nil
}

func seriesBody(s model.Series) ([]byte, error) {
	buf, err := appendStr(nil, s.Name)
	if err != nil {
		return nil, err
	}
	labels := s.CanonicalLabels()
	if len(labels) > maxLabels {
		return nil, errCorrupt
	}
	buf = binary.AppendUvarint(buf, uint64(len(labels)))
	for _, label := range labels {
		buf, err = appendStr(buf, label.Name)
		if err != nil {
			return nil, err
		}
		buf, err = appendStr(buf, label.Value)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func parseSeriesBody(b []byte) (model.Series, error) {
	name, rest, err := readStr(b)
	if err != nil {
		return model.Series{}, err
	}
	n, k := binary.Uvarint(rest)
	if k <= 0 || n > maxLabels {
		return model.Series{}, errCorrupt
	}
	rest = rest[k:]
	var labels []model.Label
	if n > 0 {
		labels = make([]model.Label, 0, n)
	}
	for i := uint64(0); i < n; i++ {
		var ln, lv string
		ln, rest, err = readStr(rest)
		if err != nil {
			return model.Series{}, err
		}
		lv, rest, err = readStr(rest)
		if err != nil {
			return model.Series{}, err
		}
		labels = append(labels, model.Label{Name: ln, Value: lv})
	}
	if len(rest) != 0 {
		return model.Series{}, errCorrupt
	}
	return model.Series{Name: name, Labels: labels}, nil
}

func seriesIndexKey(s model.Series) ([]byte, error) {
	body, err := seriesBody(s)
	if err != nil {
		return nil, err
	}
	return append([]byte{prefixSeries}, body...), nil
}

func parseSeriesIndexKey(key []byte) (model.Series, error) {
	if len(key) == 0 || key[0] != prefixSeries {
		return model.Series{}, errCorrupt
	}
	return parseSeriesBody(key[1:])
}

func seriesRevKey(id uint64) []byte {
	b := make([]byte, 1+8)
	b[0] = prefixSeriesID
	binary.BigEndian.PutUint64(b[1:], id)
	return b
}

func parseSeriesRevKey(key []byte) (uint64, error) {
	if len(key) != 1+8 || key[0] != prefixSeriesID {
		return 0, errCorrupt
	}
	return binary.BigEndian.Uint64(key[1:]), nil
}

func sampleKey(id uint64, chunkStart int64) []byte {
	return keyIDTime(prefixSample, id, chunkStart)
}

func parseSampleKey(key []byte) (uint64, int64, error) {
	return parseIDTime(prefixSample, key)
}

func rollupKey(kind byte, id uint64, bucketStart int64) []byte {
	return keyIDTime(kind, id, bucketStart)
}

func idPrefix(kind byte, id uint64) []byte {
	b := make([]byte, 1+8)
	b[0] = kind
	binary.BigEndian.PutUint64(b[1:], id)
	return b
}

func parseRollupKey(key []byte) (byte, uint64, int64, error) {
	if len(key) != 1+8+8 {
		return 0, 0, 0, errCorrupt
	}
	kind := key[0]
	if kind != prefixRollup5m && kind != prefixRollup1h {
		return 0, 0, 0, errCorrupt
	}
	id, ts, err := parseIDTime(kind, key)
	if err != nil {
		return 0, 0, 0, err
	}
	return kind, id, ts, nil
}

func logKey(ts int64, seq uint64) []byte {
	return keyTimeSeq(prefixLog, ts, seq)
}

func parseLogKey(key []byte) (int64, uint64, error) {
	return parseTimeSeq(prefixLog, key)
}

func alertKey(ts int64, seq uint64) []byte {
	return keyTimeSeq(prefixAlert, ts, seq)
}

func trapKey(ts int64, seq uint64) []byte {
	return keyTimeSeq(prefixTrap, ts, seq)
}

func trapIndexKey(source string, ts int64, seq uint64) ([]byte, error) {
	buf, err := trapIndexPrefix(source)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, orderedInt64(ts))
	buf = binary.BigEndian.AppendUint64(buf, seq)
	return buf, nil
}

func trapIndexPrefix(source string) ([]byte, error) {
	return appendStr([]byte{prefixTrapIdx}, source)
}

func parseTrapIndexKey(key []byte) (source string, ts int64, seq uint64, err error) {
	if len(key) == 0 || key[0] != prefixTrapIdx {
		return "", 0, 0, errCorrupt
	}
	source, rest, err := readStr(key[1:])
	if err != nil {
		return "", 0, 0, err
	}
	if len(rest) != 16 {
		return "", 0, 0, errCorrupt
	}
	ts = unorderedInt64(binary.BigEndian.Uint64(rest[:8]))
	seq = binary.BigEndian.Uint64(rest[8:16])
	return source, ts, seq, nil
}

func logIndexKey(host string, severity int32, ts int64, seq uint64) ([]byte, error) {
	buf, err := logIndexPrefix(host, severity)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, orderedInt64(ts))
	buf = binary.BigEndian.AppendUint64(buf, seq)
	return buf, nil
}

func logIndexPrefix(host string, severity int32) ([]byte, error) {
	buf, err := appendStr([]byte{prefixLogIdx}, host)
	if err != nil {
		return nil, err
	}
	return binary.BigEndian.AppendUint32(buf, uint32(severity)), nil
}

func parseLogIndexKey(key []byte) (host string, severity int32, ts int64, seq uint64, err error) {
	if len(key) == 0 || key[0] != prefixLogIdx {
		return "", 0, 0, 0, errCorrupt
	}
	host, rest, err := readStr(key[1:])
	if err != nil {
		return "", 0, 0, 0, err
	}
	if len(rest) < 4+8+8 {
		return "", 0, 0, 0, errCorrupt
	}
	severity = int32(binary.BigEndian.Uint32(rest[:4]))
	ts = unorderedInt64(binary.BigEndian.Uint64(rest[4:12]))
	seq = binary.BigEndian.Uint64(rest[12:20])
	if len(rest) != 20 {
		return "", 0, 0, 0, errCorrupt
	}
	return host, severity, ts, seq, nil
}

func outageKey(target string, start int64) ([]byte, error) {
	ip, iface := splitOutageTarget(target)
	buf, err := outagePrefix(ip, iface)
	if err != nil {
		return nil, err
	}
	return binary.BigEndian.AppendUint64(buf, orderedInt64(start)), nil
}

func outagePrefix(ip, iface string) ([]byte, error) {
	buf, err := appendStr([]byte{prefixOutage}, ip)
	if err != nil {
		return nil, err
	}
	return appendStr(buf, iface)
}

func parseOutageKey(key []byte) (string, int64, error) {
	if len(key) == 0 || key[0] != prefixOutage {
		return "", 0, errCorrupt
	}
	ip, rest, err := readStr(key[1:])
	if err != nil {
		return "", 0, err
	}
	iface, rest, err := readStr(rest)
	if err != nil {
		return "", 0, err
	}
	if len(rest) != 8 {
		return "", 0, errCorrupt
	}
	return joinOutageTarget(ip, iface), unorderedInt64(binary.BigEndian.Uint64(rest)), nil
}

func splitOutageTarget(target string) (ip, iface string) {
	if device, check, ok := model.SplitCheckTarget(target); ok {
		return device, model.CheckOutageField(check)
	}
	device, iface, ok := model.SplitLinkTarget(target)
	if !ok {
		return target, ""
	}
	return device, iface
}

func joinOutageTarget(ip, iface string) string {
	if iface == "" {
		return ip
	}
	if strings.HasPrefix(iface, "\x1e") {
		return model.CheckTarget(ip, strings.TrimPrefix(iface, "\x1e"))
	}
	return model.LinkTarget(ip, iface)
}

func targetMetaKey(ip string) ([]byte, error) {
	return appendStr([]byte{prefixTarget}, ip)
}

func parseTargetMetaKey(key []byte) (string, error) {
	if len(key) == 0 || key[0] != prefixTarget {
		return "", errCorrupt
	}
	ip, rest, err := readStr(key[1:])
	if err != nil {
		return "", err
	}
	if len(rest) != 0 {
		return "", errCorrupt
	}
	return ip, nil
}

func keyIDTime(kind byte, id uint64, ts int64) []byte {
	b := make([]byte, 1+8+8)
	b[0] = kind
	binary.BigEndian.PutUint64(b[1:9], id)
	binary.BigEndian.PutUint64(b[9:17], orderedInt64(ts))
	return b
}

func parseIDTime(kind byte, key []byte) (uint64, int64, error) {
	if len(key) != 17 || key[0] != kind {
		return 0, 0, errCorrupt
	}
	return binary.BigEndian.Uint64(key[1:9]), unorderedInt64(binary.BigEndian.Uint64(key[9:17])), nil
}

func keyTimeSeq(kind byte, ts int64, seq uint64) []byte {
	b := make([]byte, 1+8+8)
	b[0] = kind
	binary.BigEndian.PutUint64(b[1:9], orderedInt64(ts))
	binary.BigEndian.PutUint64(b[9:17], seq)
	return b
}

func parseTimeSeq(kind byte, key []byte) (int64, uint64, error) {
	if len(key) != 17 || key[0] != kind {
		return 0, 0, errCorrupt
	}
	return unorderedInt64(binary.BigEndian.Uint64(key[1:9])), binary.BigEndian.Uint64(key[9:17]), nil
}

// prefixSuccessor is the smallest key strictly after every key with this
// prefix. A nil result means the prefix has no exclusive upper bound.
func prefixSuccessor(prefix []byte) []byte {
	out := append([]byte(nil), prefix...)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out[:i+1]
		}
	}
	return nil
}

// alignDown returns the greatest multiple of width that is <= ts.
// width must be positive. Multiples are taken from the Unix epoch so a
// 5-minute bucket and a 2-hour chunk never disagree about a boundary.
func alignDown(ts, width int64) int64 {
	if width <= 0 {
		panic("storage: non-positive width")
	}
	mod := ts % width
	if mod < 0 {
		mod += width
	}
	return ts - mod
}

func chunkStart(ts int64) int64 { return alignDown(ts, chunkNanos()) }

// inRange reports whether ts is inside the half-open range. A zero bound
// is unbounded on that side.
func inRange(ts, start, end time.Time) bool {
	if !start.IsZero() && ts.Before(start) {
		return false
	}
	if !end.IsZero() && !ts.Before(end) {
		return false
	}
	return true
}

func fitInt32(n int) (int32, error) {
	if int(int32(n)) != n {
		return 0, fmt.Errorf("storage: integer %d out of range", n)
	}
	return int32(n), nil
}

// orderedInt64 maps a signed timestamp onto an unsigned integer that sorts
// in the same order. Raw big-endian of a negative int64 sorts after every
// positive value because the sign bit is set.
func orderedInt64(v int64) uint64 { return uint64(v) ^ (1 << 63) }

func unorderedInt64(v uint64) int64 { return int64(v ^ (1 << 63)) }
