// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package syslog

import (
	"fmt"
	"strconv"

	"github.com/seanmcadam/barnacle/internal/parse"
)

// nextFrame pulls one TCP frame from buf.
// A frame that starts with a digit is RFC 6587 octet-counting. Any other
// frame runs until a newline. needMore is true when buf is an incomplete
// frame and the caller should read again. rest is the unparsed tail.
func nextFrame(buf []byte) (frame, rest []byte, needMore bool, err error) {
	if len(buf) == 0 {
		return nil, buf, true, nil
	}
	if buf[0] >= '0' && buf[0] <= '9' {
		return octetFrame(buf)
	}
	for i, c := range buf {
		if c != '\n' {
			continue
		}
		frame = trimCR(buf[:i])
		if len(frame) > parse.MaxSyslog {
			return nil, nil, false, fmt.Errorf("syslog: frame is %d bytes", len(frame))
		}
		return frame, buf[i+1:], false, nil
	}
	if len(buf) > parse.MaxSyslog {
		return nil, nil, false, fmt.Errorf("syslog: frame is %d bytes", len(buf))
	}
	return nil, buf, true, nil
}

// flushFrame returns a trailing non-empty message left when the peer
// closes the connection. An unfinished octet count is an error.
func flushFrame(buf []byte) ([]byte, error) {
	if len(buf) == 0 {
		return nil, nil
	}
	if buf[0] >= '0' && buf[0] <= '9' {
		frame, rest, needMore, err := octetFrame(buf)
		if err != nil {
			return nil, err
		}
		if needMore || len(rest) != 0 {
			return nil, fmt.Errorf("syslog: truncated octet frame")
		}
		return frame, nil
	}
	frame := trimCR(buf)
	if len(frame) > parse.MaxSyslog {
		return nil, fmt.Errorf("syslog: frame is %d bytes", len(frame))
	}
	return frame, nil
}

func octetFrame(buf []byte) (frame, rest []byte, needMore bool, err error) {
	i := 0
	for i < len(buf) && buf[i] >= '0' && buf[i] <= '9' {
		i++
		if i > 10 {
			return nil, nil, false, fmt.Errorf("syslog: octet count")
		}
	}
	if i == len(buf) {
		return nil, buf, true, nil
	}
	if buf[i] != ' ' {
		return nil, nil, false, fmt.Errorf("syslog: octet count")
	}
	n, err := strconv.Atoi(string(buf[:i]))
	if err != nil || n < 1 || n > parse.MaxSyslog {
		return nil, nil, false, fmt.Errorf("syslog: octet count")
	}
	start := i + 1
	if len(buf) < start+n {
		return nil, buf, true, nil
	}
	return buf[start : start+n], buf[start+n:], false, nil
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}
