// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
	"sort"
)

// Gorilla XOR compression of timestamps and values, from Pelkonen et al.,
// "Gorilla: A Fast, Scalable, In-Memory Time Series Database", VLDB 2015.
// The framing (magic, count, and a 64-bit delta-of-delta fallback) is
// Barnacle's. Chunks are not byte-compatible with any other implementation.
//
// Timestamps are delta-of-delta. Values are XOR with the previous value.
// A chunk is self-contained: the first timestamp and value are stored in
// full so encode and decode do not need the key.

const chunkMagic = "BG1"

// maxPoints caps one chunk. Two hours of one-second samples is 7,200 points.
// A denser series is split across more than one key in the same 2-hour
// window so this 16-bit count cannot overflow.
const maxPoints = 1 << 16

var errChunk = errors.New("storage: bad chunk")

type point struct {
	t int64
	v float64
}

type bitWriter struct {
	buf []byte
	cur byte
	n   uint
}

func (w *bitWriter) writeBit(bit uint8) {
	if bit&1 == 1 {
		w.cur |= 1 << (7 - w.n)
	}
	w.n++
	if w.n == 8 {
		w.buf = append(w.buf, w.cur)
		w.cur = 0
		w.n = 0
	}
}

func (w *bitWriter) writeBits(v uint64, n int) error {
	if n < 0 || n > 64 {
		return errChunk
	}
	for n > 0 {
		n--
		var bit uint8
		if (v>>uint(n))&1 == 1 {
			bit = 1
		}
		w.writeBit(bit)
	}
	return nil
}

func (w *bitWriter) bytes() []byte {
	if w.n > 0 {
		w.buf = append(w.buf, w.cur)
		w.cur = 0
		w.n = 0
	}
	return w.buf
}

type bitReader struct {
	buf []byte
	i   int
	n   uint
}

func (r *bitReader) readBit() (uint8, error) {
	if r.i >= len(r.buf) {
		return 0, errChunk
	}
	bit := (r.buf[r.i] >> (7 - r.n)) & 1
	r.n++
	if r.n == 8 {
		r.i++
		r.n = 0
	}
	return bit, nil
}

func (r *bitReader) readBits(n int) (uint64, error) {
	if n < 0 || n > 64 {
		return 0, errChunk
	}
	var v uint64
	for i := 0; i < n; i++ {
		bit, err := r.readBit()
		if err != nil {
			return 0, err
		}
		v = (v << 1) | uint64(bit)
	}
	return v, nil
}

func (r *bitReader) leftover() bool {
	if r.n == 0 {
		return r.i != len(r.buf)
	}
	return r.i != len(r.buf)-1
}

// encodeChunk compresses points. Timestamps must already be strictly
// increasing. An empty slice encodes to a header with a zero count.
func encodeChunk(points []point) ([]byte, error) {
	if len(points) > maxPoints {
		return nil, errChunk
	}
	buf := append([]byte{}, chunkMagic...)
	buf = binary.AppendUvarint(buf, uint64(len(points)))
	if len(points) == 0 {
		return buf, nil
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(points[0].t))
	buf = append(buf, ts[:]...)
	var vb [8]byte
	binary.BigEndian.PutUint64(vb[:], math.Float64bits(points[0].v))
	buf = append(buf, vb[:]...)

	var bitsOut bitWriter
	prevT := points[0].t
	var prevDelta int64
	prevV := math.Float64bits(points[0].v)
	lead := uint8(0xff)
	trail := uint8(0)
	for i := 1; i < len(points); i++ {
		if points[i].t <= prevT {
			return nil, errChunk
		}
		delta := points[i].t - prevT
		dod := delta - prevDelta
		if err := writeDOD(&bitsOut, dod); err != nil {
			return nil, err
		}
		prevDelta = delta
		prevT = points[i].t
		xor := math.Float64bits(points[i].v) ^ prevV
		if err := writeXOR(&bitsOut, xor, &lead, &trail); err != nil {
			return nil, err
		}
		prevV = math.Float64bits(points[i].v)
	}
	return append(buf, bitsOut.bytes()...), nil
}

func writeDOD(w *bitWriter, dod int64) error {
	switch {
	case dod == 0:
		w.writeBit(0)
		return nil
	case dod >= -63 && dod <= 64:
		w.writeBit(1)
		w.writeBit(0)
		return w.writeBits(uint64(dod+63), 7)
	case dod >= -255 && dod <= 256:
		w.writeBit(1)
		w.writeBit(1)
		w.writeBit(0)
		return w.writeBits(uint64(dod+255), 9)
	case dod >= -2047 && dod <= 2048:
		w.writeBit(1)
		w.writeBit(1)
		w.writeBit(1)
		w.writeBit(0)
		return w.writeBits(uint64(dod+2047), 12)
	default:
		w.writeBit(1)
		w.writeBit(1)
		w.writeBit(1)
		w.writeBit(1)
		return w.writeBits(uint64(dod), 64)
	}
}

func writeXOR(w *bitWriter, xor uint64, lead, trail *uint8) error {
	if xor == 0 {
		w.writeBit(0)
		return nil
	}
	w.writeBit(1)
	lz := bits.LeadingZeros64(xor)
	tz := bits.TrailingZeros64(xor)
	if lz > 31 {
		lz = 31
	}
	if *lead != 0xff && lz >= int(*lead) && tz >= int(*trail) {
		w.writeBit(0)
		sig := 64 - int(*lead) - int(*trail)
		return w.writeBits(xor>>uint(*trail), sig)
	}
	*lead = uint8(lz)
	*trail = uint8(tz)
	w.writeBit(1)
	if err := w.writeBits(uint64(lz), 5); err != nil {
		return err
	}
	sig := 64 - lz - tz
	stored := sig
	if stored == 64 {
		// 64 does not fit in 6 bits. Zero is not a real width (a zero XOR
		// took the other branch), so the decoder reads 0 as 64.
		stored = 0
	}
	if err := w.writeBits(uint64(stored), 6); err != nil {
		return err
	}
	return w.writeBits(xor>>uint(tz), sig)
}

func decodeChunk(b []byte) ([]point, error) {
	if len(b) < len(chunkMagic) || string(b[:len(chunkMagic)]) != chunkMagic {
		return nil, errChunk
	}
	rest := b[len(chunkMagic):]
	n, k := binary.Uvarint(rest)
	if k <= 0 || n > maxPoints {
		return nil, errChunk
	}
	rest = rest[k:]
	if n == 0 {
		if len(rest) != 0 {
			return nil, errChunk
		}
		return nil, nil
	}
	if len(rest) < 16 {
		return nil, errChunk
	}
	points := make([]point, n)
	points[0].t = int64(binary.BigEndian.Uint64(rest[:8]))
	points[0].v = math.Float64frombits(binary.BigEndian.Uint64(rest[8:16]))
	r := bitReader{buf: rest[16:]}
	prevT := points[0].t
	var prevDelta int64
	prevV := math.Float64bits(points[0].v)
	lead := uint8(0xff)
	trail := uint8(0)
	for i := 1; i < int(n); i++ {
		dod, err := readDOD(&r)
		if err != nil {
			return nil, err
		}
		delta := prevDelta + dod
		ts := prevT + delta
		if ts <= prevT {
			return nil, errChunk
		}
		xor, err := readXOR(&r, &lead, &trail)
		if err != nil {
			return nil, err
		}
		prevDelta = delta
		prevT = ts
		prevV ^= xor
		points[i].t = ts
		points[i].v = math.Float64frombits(prevV)
	}
	if r.leftover() {
		return nil, errChunk
	}
	return points, nil
}

func readDOD(r *bitReader) (int64, error) {
	b0, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if b0 == 0 {
		return 0, nil
	}
	b1, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if b1 == 0 {
		stored, err := r.readBits(7)
		if err != nil {
			return 0, err
		}
		return int64(stored) - 63, nil
	}
	b2, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if b2 == 0 {
		stored, err := r.readBits(9)
		if err != nil {
			return 0, err
		}
		return int64(stored) - 255, nil
	}
	b3, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if b3 == 0 {
		stored, err := r.readBits(12)
		if err != nil {
			return 0, err
		}
		return int64(stored) - 2047, nil
	}
	stored, err := r.readBits(64)
	if err != nil {
		return 0, err
	}
	return int64(stored), nil
}

func readXOR(r *bitReader, lead, trail *uint8) (uint64, error) {
	b0, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if b0 == 0 {
		return 0, nil
	}
	b1, err := r.readBit()
	if err != nil {
		return 0, err
	}
	var lz, tz, sig int
	if b1 == 0 {
		if *lead == 0xff {
			return 0, errChunk
		}
		lz = int(*lead)
		tz = int(*trail)
		sig = 64 - lz - tz
	} else {
		rawLead, err := r.readBits(5)
		if err != nil {
			return 0, err
		}
		rawSig, err := r.readBits(6)
		if err != nil {
			return 0, err
		}
		lz = int(rawLead)
		sig = int(rawSig)
		if sig == 0 {
			sig = 64
		}
		tz = 64 - lz - sig
		if tz < 0 {
			return 0, errChunk
		}
		*lead = uint8(lz)
		*trail = uint8(tz)
	}
	if sig < 0 || sig > 64 {
		return 0, errChunk
	}
	body, err := r.readBits(sig)
	if err != nil {
		return 0, err
	}
	return body << uint(tz), nil
}

// mergePoints returns existing and incoming sorted by time. A timestamp
// that appears in both keeps the incoming value. incoming is applied last.
func mergePoints(existing, incoming []point) []point {
	all := make([]point, 0, len(existing)+len(incoming))
	all = append(all, existing...)
	all = append(all, incoming...)
	return canonicalizePoints(all)
}

func canonicalizePoints(in []point) []point {
	if len(in) == 0 {
		return nil
	}
	order := make([]int64, 0, len(in))
	seen := make(map[int64]struct{}, len(in))
	val := make(map[int64]float64, len(in))
	for _, p := range in {
		if _, ok := seen[p.t]; !ok {
			order = append(order, p.t)
			seen[p.t] = struct{}{}
		}
		val[p.t] = p.v
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	out := make([]point, len(order))
	for i, ts := range order {
		out[i] = point{t: ts, v: val[ts]}
	}
	return out
}
