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
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func encodeRollup(min, max, sum float64, count uint32) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint64(b[0:8], math.Float64bits(min))
	binary.BigEndian.PutUint64(b[8:16], math.Float64bits(max))
	binary.BigEndian.PutUint64(b[16:24], math.Float64bits(sum))
	binary.BigEndian.PutUint32(b[24:28], count)
	return b
}

func decodeRollup(b []byte) (min, max, sum float64, count uint32, err error) {
	if len(b) != 28 {
		return 0, 0, 0, 0, errCorrupt
	}
	min = math.Float64frombits(binary.BigEndian.Uint64(b[0:8]))
	max = math.Float64frombits(binary.BigEndian.Uint64(b[8:16]))
	sum = math.Float64frombits(binary.BigEndian.Uint64(b[16:24]))
	count = binary.BigEndian.Uint32(b[24:28])
	if count == 0 {
		return 0, 0, 0, 0, errCorrupt
	}
	return min, max, sum, count, nil
}

func encodeLog(e model.LogEvent) ([]byte, error) {
	fac, err := fitInt32(e.Facility)
	if err != nil {
		return nil, err
	}
	sev, err := fitInt32(e.Severity)
	if err != nil {
		return nil, err
	}
	buf := binary.BigEndian.AppendUint32(nil, uint32(fac))
	buf = binary.BigEndian.AppendUint32(buf, uint32(sev))
	buf, err = appendStr(buf, e.Host)
	if err != nil {
		return nil, err
	}
	return appendStr(buf, e.Message)
}

func decodeLog(b []byte, ts time.Time) (model.LogEvent, error) {
	if len(b) < 8 {
		return model.LogEvent{}, errCorrupt
	}
	e := model.LogEvent{
		Time:     ts,
		Facility: int(int32(binary.BigEndian.Uint32(b[:4]))),
		Severity: int(int32(binary.BigEndian.Uint32(b[4:8]))),
	}
	var err error
	e.Host, b, err = readStr(b[8:])
	if err != nil {
		return model.LogEvent{}, err
	}
	e.Message, b, err = readStr(b)
	if err != nil {
		return model.LogEvent{}, err
	}
	if len(b) != 0 {
		return model.LogEvent{}, errCorrupt
	}
	return e, nil
}

func encodeOutageEnd(end time.Time) []byte {
	if end.IsZero() {
		return []byte{0}
	}
	b := make([]byte, 9)
	b[0] = 1
	binary.BigEndian.PutUint64(b[1:], uint64(end.UnixNano()))
	return b
}

func decodeOutageEnd(b []byte) (time.Time, error) {
	if len(b) == 1 && b[0] == 0 {
		return time.Time{}, nil
	}
	if len(b) == 9 && b[0] == 1 {
		return time.Unix(0, int64(binary.BigEndian.Uint64(b[1:]))).UTC(), nil
	}
	return time.Time{}, errCorrupt
}

func encodeAlert(a model.Alert) ([]byte, error) {
	buf, err := appendStr(nil, a.Target)
	if err != nil {
		return nil, err
	}
	buf, err = appendStr(buf, a.Name)
	if err != nil {
		return nil, err
	}
	buf, err = appendStr(buf, string(a.State))
	if err != nil {
		return nil, err
	}
	return appendStr(buf, a.Message)
}

func decodeAlert(b []byte, ts time.Time) (model.Alert, error) {
	var a model.Alert
	var err error
	a.Time = ts
	a.Target, b, err = readStr(b)
	if err != nil {
		return model.Alert{}, err
	}
	a.Name, b, err = readStr(b)
	if err != nil {
		return model.Alert{}, err
	}
	var state string
	state, b, err = readStr(b)
	if err != nil {
		return model.Alert{}, err
	}
	a.State = model.State(state)
	a.Message, b, err = readStr(b)
	if err != nil {
		return model.Alert{}, err
	}
	if len(b) != 0 {
		return model.Alert{}, errCorrupt
	}
	return a, nil
}

func encodeTrap(e model.TrapEvent) ([]byte, error) {
	buf, err := appendStr(nil, e.Source)
	if err != nil {
		return nil, err
	}
	buf, err = appendStr(buf, e.OID)
	if err != nil {
		return nil, err
	}
	buf, err = appendStr(buf, e.Name)
	if err != nil {
		return nil, err
	}
	if len(e.VarBinds) > maxLabels {
		return nil, errCorrupt
	}
	buf = binary.AppendUvarint(buf, uint64(len(e.VarBinds)))
	for _, vb := range e.VarBinds {
		buf, err = appendStr(buf, vb.OID)
		if err != nil {
			return nil, err
		}
		buf, err = appendStr(buf, vb.Value)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func decodeTrap(b []byte, ts time.Time) (model.TrapEvent, error) {
	var e model.TrapEvent
	var err error
	e.Time = ts
	e.Source, b, err = readStr(b)
	if err != nil {
		return model.TrapEvent{}, err
	}
	e.OID, b, err = readStr(b)
	if err != nil {
		return model.TrapEvent{}, err
	}
	e.Name, b, err = readStr(b)
	if err != nil {
		return model.TrapEvent{}, err
	}
	n, k := binary.Uvarint(b)
	if k <= 0 || n > maxLabels {
		return model.TrapEvent{}, errCorrupt
	}
	b = b[k:]
	if n > 0 {
		e.VarBinds = make([]model.VarBind, 0, n)
	}
	for i := uint64(0); i < n; i++ {
		var vb model.VarBind
		vb.OID, b, err = readStr(b)
		if err != nil {
			return model.TrapEvent{}, err
		}
		vb.Value, b, err = readStr(b)
		if err != nil {
			return model.TrapEvent{}, err
		}
		e.VarBinds = append(e.VarBinds, vb)
	}
	if len(b) != 0 {
		return model.TrapEvent{}, errCorrupt
	}
	return e, nil
}

func encodeTargetMeta(meta model.TargetMeta) ([]byte, error) {
	return appendStr(nil, meta.Name)
}

func decodeTargetMeta(ip string, b []byte) (model.TargetMeta, error) {
	name, rest, err := readStr(b)
	if err != nil {
		return model.TargetMeta{}, err
	}
	if len(rest) != 0 {
		return model.TargetMeta{}, errCorrupt
	}
	return model.TargetMeta{IP: ip, Name: name}, nil
}

func instant(ts int64) time.Time {
	return time.Unix(0, ts).UTC()
}
