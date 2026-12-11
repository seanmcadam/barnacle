// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/seanmcadam/barnacle/internal/model"
)

type matcher struct {
	name  string
	op    string
	value string
	re    *regexp.Regexp
}

type selector struct {
	name     string
	matchers []matcher
}

func parseSelector(query string) (selector, error) {
	s := strings.TrimSpace(query)
	if s == "" {
		return selector{}, fmt.Errorf("empty query")
	}
	var sel selector
	i := 0
	if i < len(s) && s[i] != '{' {
		name, next, err := ident(s, i)
		if err != nil {
			return selector{}, err
		}
		sel.name = name
		i = next
	}
	if i < len(s) && s[i] == '{' {
		matchers, next, err := matchers(s, i)
		if err != nil {
			return selector{}, err
		}
		sel.matchers = matchers
		i = next
	}
	if i != len(s) || (sel.name == "" && len(sel.matchers) == 0) {
		return selector{}, fmt.Errorf("unsupported query %q", query)
	}
	return sel, nil
}

func ident(s string, i int) (string, int, error) {
	start := i
	if i >= len(s) || !identStart(rune(s[i])) {
		return "", i, fmt.Errorf("expected metric name")
	}
	i++
	for i < len(s) && identCont(rune(s[i])) {
		i++
	}
	return s[start:i], i, nil
}

func identStart(r rune) bool {
	return r == '_' || r == ':' || unicode.IsLetter(r)
}

func identCont(r rune) bool {
	return identStart(r) || unicode.IsDigit(r)
}

func matchers(s string, i int) ([]matcher, int, error) {
	if i >= len(s) || s[i] != '{' {
		return nil, i, fmt.Errorf("expected '{'")
	}
	i++
	var out []matcher
	for {
		i = skipSpace(s, i)
		if i < len(s) && s[i] == '}' {
			return out, i + 1, nil
		}
		name, next, err := ident(s, i)
		if err != nil {
			return nil, i, err
		}
		i = next
		op, next, err := op(s, i)
		if err != nil {
			return nil, i, err
		}
		i = next
		value, next, err := quoted(s, i)
		if err != nil {
			return nil, i, err
		}
		i = next
		m := matcher{name: name, op: op, value: value}
		if op == "=~" || op == "!~" {
			re, err := regexp.Compile(value)
			if err != nil {
				return nil, i, err
			}
			m.re = re
		}
		out = append(out, m)
		i = skipSpace(s, i)
		if i < len(s) && s[i] == ',' {
			i++
			continue
		}
		if i < len(s) && s[i] == '}' {
			return out, i + 1, nil
		}
		return nil, i, fmt.Errorf("expected ',' or '}'")
	}
}

func op(s string, i int) (string, int, error) {
	for _, candidate := range []string{"=~", "!~", "!=", "="} {
		if strings.HasPrefix(s[i:], candidate) {
			return candidate, i + len(candidate), nil
		}
	}
	return "", i, fmt.Errorf("expected matcher operator")
}

func quoted(s string, i int) (string, int, error) {
	if i >= len(s) || s[i] != '"' {
		return "", i, fmt.Errorf("expected quoted value")
	}
	i++
	var b strings.Builder
	for i < len(s) {
		switch s[i] {
		case '"':
			return b.String(), i + 1, nil
		case '\\':
			if i+1 >= len(s) {
				return "", i, fmt.Errorf("bad escape")
			}
			switch s[i+1] {
			case '\\', '"':
				b.WriteByte(s[i+1])
			case 'n':
				b.WriteByte('\n')
			default:
				return "", i, fmt.Errorf("bad escape")
			}
			i += 2
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return "", i, fmt.Errorf("unterminated string")
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func (s selector) matches(series model.Series) bool {
	if s.name != "" && series.Name != s.name {
		return false
	}
	labels := map[string]string{"__name__": series.Name}
	for _, label := range series.Labels {
		labels[label.Name] = label.Value
	}
	for _, m := range s.matchers {
		if !m.matches(labels[m.name]) {
			return false
		}
	}
	return true
}

func (m matcher) matches(value string) bool {
	switch m.op {
	case "=":
		return value == m.value
	case "!=":
		return value != m.value
	case "=~":
		return m.re != nil && m.re.MatchString(value)
	case "!~":
		return m.re != nil && !m.re.MatchString(value)
	default:
		return false
	}
}

func anyMatch(selectors []selector, series model.Series) bool {
	if len(selectors) == 0 {
		return true
	}
	for _, sel := range selectors {
		if sel.matches(series) {
			return true
		}
	}
	return false
}
