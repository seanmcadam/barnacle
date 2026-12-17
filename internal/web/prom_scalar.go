// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"errors"
	"strconv"
	"strings"
)

const (
	maxScalarLen   = 1024
	maxScalarDepth = 32
)

// evalScalar reports whether query is a numeric literal or scalar
// arithmetic, and the value when it is. ok is false when query is a
// series selector instead. A scalar that does not parse returns ok with
// an error so the caller does not treat "1+" as a metric name.
func evalScalar(query string) (float64, bool, error) {
	s := strings.TrimSpace(query)
	if s == "" || !scalarPrefix(s) {
		return 0, false, nil
	}
	if len(s) > maxScalarLen {
		return 0, true, errPromData("bad expression")
	}
	p := scalarParser{s: s}
	v, err := p.parseAdd()
	if err != nil {
		return 0, true, err
	}
	p.skip()
	if p.i != len(p.s) {
		return 0, true, errPromData("bad expression")
	}
	return v, true, nil
}

func scalarPrefix(s string) bool {
	switch s[0] {
	case '+', '-', '(', '.':
		return true
	default:
		return s[0] >= '0' && s[0] <= '9'
	}
}

type scalarParser struct {
	s     string
	i     int
	depth int
}

func (p *scalarParser) parseAdd() (float64, error) {
	if err := p.enter(); err != nil {
		return 0, err
	}
	defer p.leave()
	left, err := p.parseMul()
	if err != nil {
		return 0, err
	}
	for {
		p.skip()
		op := p.peek()
		if op != '+' && op != '-' {
			return left, nil
		}
		p.i++
		right, err := p.parseMul()
		if err != nil {
			return 0, err
		}
		if op == '+' {
			left += right
		} else {
			left -= right
		}
	}
}

func (p *scalarParser) parseMul() (float64, error) {
	left, err := p.parseUnary()
	if err != nil {
		return 0, err
	}
	for {
		p.skip()
		op := p.peek()
		if op != '*' && op != '/' {
			return left, nil
		}
		p.i++
		right, err := p.parseUnary()
		if err != nil {
			return 0, err
		}
		if op == '*' {
			left *= right
			continue
		}
		// Float division by zero is +Inf, -Inf, or NaN. Prometheus returns
		// those values rather than an error.
		left /= right
	}
}

func (p *scalarParser) parseUnary() (float64, error) {
	if err := p.enter(); err != nil {
		return 0, err
	}
	defer p.leave()
	p.skip()
	op := p.peek()
	if op == '+' || op == '-' {
		p.i++
		v, err := p.parseUnary()
		if err != nil {
			return 0, err
		}
		if op == '-' {
			return -v, nil
		}
		return v, nil
	}
	return p.parsePrimary()
}

func (p *scalarParser) parsePrimary() (float64, error) {
	p.skip()
	if p.peek() == '(' {
		p.i++
		v, err := p.parseAdd()
		if err != nil {
			return 0, err
		}
		p.skip()
		if p.peek() != ')' {
			return 0, errPromData("bad expression")
		}
		p.i++
		return v, nil
	}
	return p.number()
}

func (p *scalarParser) number() (float64, error) {
	start := p.i
	if p.peek() == '.' {
		p.i++
		if !p.digits() {
			return 0, errPromData("bad expression")
		}
	} else if !p.digits() {
		return 0, errPromData("bad expression")
	}
	if p.peek() == '.' {
		p.i++
		if !p.digits() {
			return 0, errPromData("bad expression")
		}
	}
	if p.peek() == 'e' || p.peek() == 'E' {
		p.i++
		if p.peek() == '+' || p.peek() == '-' {
			p.i++
		}
		if !p.digits() {
			return 0, errPromData("bad expression")
		}
	}
	v, err := strconv.ParseFloat(p.s[start:p.i], 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, errPromData("bad expression")
	}
	return v, nil
}

func (p *scalarParser) digits() bool {
	if p.i >= len(p.s) || p.s[p.i] < '0' || p.s[p.i] > '9' {
		return false
	}
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	return true
}

func (p *scalarParser) enter() error {
	if p.depth >= maxScalarDepth {
		return errPromData("bad expression")
	}
	p.depth++
	return nil
}

func (p *scalarParser) leave() { p.depth-- }

func (p *scalarParser) peek() byte {
	if p.i >= len(p.s) {
		return 0
	}
	return p.s[p.i]
}

func (p *scalarParser) skip() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == '\n' || p.s[p.i] == '\r') {
		p.i++
	}
}
