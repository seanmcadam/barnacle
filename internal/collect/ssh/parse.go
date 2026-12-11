// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"fmt"

	"github.com/seanmcadam/barnacle/internal/parse"
)

// ParseSection checks that output parses with the collector's parser.
// Preflight and the collector call the same functions.
func ParseSection(name string, out []byte) error {
	var err error
	switch name {
	case "loadavg":
		_, err = parse.ParseLoadavg(out)
	case "stat":
		_, err = parse.ParseProcStat(out)
	case "meminfo":
		_, err = parse.ParseMemInfo(out)
	case "netdev":
		_, err = parse.ParseProcNetDev(out)
	case "df":
		_, err = parse.ParseDF(out)
	case "sysctl":
		_, err = parse.ParseSysctl(out)
	case "vmstat":
		_, err = parse.ParseVMStat(out)
	case "netstat":
		_, err = parse.ParseNetstatIB(out)
	case "cim":
		_, err = parse.ParseCIM(out)
	default:
		return fmt.Errorf("ssh: unknown section %s", name)
	}
	if err != nil {
		return err
	}
	return nil
}
