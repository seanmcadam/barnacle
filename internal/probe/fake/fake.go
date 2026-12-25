// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fake is a probe Transport with canned answers.
package fake

import (
	"context"
	"errors"

	"sync"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
)

var errNoDishStatus = errors.New("starlink: no status")

// Transport implements probe.Transport. Closed ports stay false when the
// map has no entry. A set Err fails that step.
type Transport struct {
	Burst         parse.Burst
	PingErr       error
	PTR           string
	TCP           map[int]bool
	UDP           map[int]bool
	Agent         probe.SNMPFacts
	AgentErr      error
	SNMPPorts     []int
	Ident         string
	Pages         map[string]probe.HTTPFacts
	HTTPFail      map[string]error
	PageErr       error
	Answer        bool
	AnswerErr     error
	Dish          bool
	DishErr       error
	OIDs          map[string]probe.SNMPValue
	GetErr        error
	DishStatus    probe.StarlinkStatus
	DishStatusErr error
	StatusCalls   int
	CounterSnaps  [][]snmp.IfaceCounters
	CounterErr    error
	counterN      int
	counterMu     sync.Mutex
}

var _ probe.Transport = (*Transport)(nil)

func (t *Transport) Ping(ctx context.Context, host string) (parse.Burst, error) {
	if err := ctx.Err(); err != nil {
		return parse.Burst{}, err
	}
	if t.PingErr != nil {
		return parse.Burst{}, t.PingErr
	}
	burst := t.Burst
	if burst.Target == "" {
		burst.Target = host
	}
	return burst, nil
}

func (t *Transport) Reverse(ctx context.Context, host string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if t.PTR != "" {
		return t.PTR, nil
	}
	return host, nil
}

func (t *Transport) TCPOpen(ctx context.Context, host string, port int) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return t.TCP[port], nil
}

func (t *Transport) UDPOpen(ctx context.Context, host string, port int, _ config.Config) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return t.UDP[port], nil
}

func (t *Transport) SNMP(ctx context.Context, host string, port int, cfg config.Config) (probe.SNMPFacts, error) {
	if err := ctx.Err(); err != nil {
		return probe.SNMPFacts{}, err
	}
	t.SNMPPorts = append(t.SNMPPorts, port)
	if t.AgentErr != nil {
		return probe.SNMPFacts{}, t.AgentErr
	}
	facts := t.Agent
	if facts.Port == 0 {
		facts.Port = port
	}
	return facts, nil
}

func (t *Transport) Banner(ctx context.Context, host string, port int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if t.Ident == "" {
		return "SSH-2.0-OpenSSH_9.0", nil
	}
	return t.Ident, nil
}

func (t *Transport) HTTP(ctx context.Context, rawURL string) (probe.HTTPFacts, error) {
	if err := ctx.Err(); err != nil {
		return probe.HTTPFacts{}, err
	}
	if t.PageErr != nil {
		return probe.HTTPFacts{}, t.PageErr
	}
	if err, ok := t.HTTPFail[rawURL]; ok {
		return probe.HTTPFacts{Err: err.Error()}, err
	}
	if t.Pages == nil {
		return probe.HTTPFacts{Status: 200}, nil
	}
	if facts, ok := t.Pages[rawURL]; ok {
		return facts, nil
	}
	return probe.HTTPFacts{Status: 200}, nil
}

func (t *Transport) DNS(ctx context.Context, server string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if t.AnswerErr != nil {
		return false, t.AnswerErr
	}
	return t.Answer, nil
}

func (t *Transport) Starlink(ctx context.Context, addr string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if t.DishErr != nil {
		return false, t.DishErr
	}
	return t.Dish, nil
}

func (t *Transport) SNMPGet(ctx context.Context, host string, port int, _ probe.SNMPFacts, oids []string) ([]probe.SNMPValue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if t.GetErr != nil {
		return nil, t.GetErr
	}
	out := make([]probe.SNMPValue, len(oids))
	for i, oid := range oids {
		if v, ok := t.OIDs[oid]; ok {
			if v.OID == "" {
				v.OID = oid
			}
			out[i] = v
			continue
		}
		out[i] = probe.SNMPValue{OID: oid}
	}
	return out, nil
}

func (t *Transport) SNMPCounters(ctx context.Context, host string, port int, _ probe.SNMPFacts, ifaces []snmp.Iface) ([]snmp.IfaceCounters, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if t.CounterErr != nil {
		return nil, t.CounterErr
	}
	t.counterMu.Lock()
	defer t.counterMu.Unlock()
	if len(t.CounterSnaps) == 0 {
		return nil, nil
	}
	i := t.counterN
	if i >= len(t.CounterSnaps) {
		i = len(t.CounterSnaps) - 1
	}
	t.counterN++
	got := append([]snmp.IfaceCounters(nil), t.CounterSnaps[i]...)
	if len(ifaces) == 0 {
		return got, nil
	}
	byName := map[string]snmp.Iface{}
	byIndex := map[int]snmp.Iface{}
	for _, iface := range ifaces {
		byName[iface.Name] = iface
		if iface.Index > 0 {
			byIndex[iface.Index] = iface
		}
	}
	out := make([]snmp.IfaceCounters, 0, len(got))
	for _, item := range got {
		req, ok := byName[item.Name]
		if !ok && item.Index > 0 {
			req, ok = byIndex[item.Index]
		}
		if !ok {
			continue
		}
		item.Name = req.Name
		if req.Index > 0 {
			item.Index = req.Index
		}
		out = append(out, item)
	}
	return out, nil
}

func (t *Transport) StarlinkStatus(ctx context.Context, addr string) (probe.StarlinkStatus, error) {
	if err := ctx.Err(); err != nil {
		return probe.StarlinkStatus{}, err
	}
	t.StatusCalls++
	if t.DishStatusErr != nil {
		return probe.StarlinkStatus{}, t.DishStatusErr
	}
	if t.DishStatus == (probe.StarlinkStatus{}) {
		return probe.StarlinkStatus{}, errNoDishStatus
	}
	return t.DishStatus, nil
}
