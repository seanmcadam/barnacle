// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"errors"
	"fmt"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

const (
	minUIPassword  = 8
	maxUIPassword  = 128
	minPassphrase  = 8
	maxPassphrase  = 256
	maxKeyComment  = 128
	minSSHFormPort = 1
	maxSSHFormPort = 65535
)

func validUIPassword(pass string) error {
	if len(pass) < minUIPassword || len(pass) > maxUIPassword {
		return fmt.Errorf("password must be %d to %d characters", minUIPassword, maxUIPassword)
	}
	return nil
}

func validRequiredPassphrase(pass string) error {
	if pass == "" {
		return errors.New("passphrase is required")
	}
	if len(pass) < minPassphrase || len(pass) > maxPassphrase {
		return fmt.Errorf("passphrase must be %d to %d characters", minPassphrase, maxPassphrase)
	}
	return nil
}

func validOptionalPassphrase(pass string) error {
	if pass == "" {
		return nil
	}
	return validRequiredPassphrase(pass)
}

func validKeyComment(comment string) error {
	if comment == "" || len(comment) > maxKeyComment {
		return fmt.Errorf("comment must be 1 to %d printable ASCII characters", maxKeyComment)
	}
	for _, r := range comment {
		if r < 0x20 || r > 0x7e || r == 0x7f {
			return errors.New("comment must be printable ASCII")
		}
	}
	return nil
}

func validProbeHost(host string) error {
	if host == "" {
		return errors.New("probe: empty host")
	}
	if err := config.ValidHost(host); err != nil {
		return fmt.Errorf("probe: host %q", host)
	}
	return nil
}

func validSSHForm(name, address, user string, port int) error {
	if name == "" || address == "" || user == "" {
		return errors.New("name, address, user, and key id are required")
	}
	if err := config.ValidTargetName(name); err != nil {
		return fmt.Errorf("name %q", name)
	}
	if err := config.ValidHost(address); err != nil {
		return fmt.Errorf("address %q", address)
	}
	if err := config.ValidSSHUser(user); err != nil {
		return err
	}
	if port < minSSHFormPort || port > maxSSHFormPort {
		return fmt.Errorf("port %d", port)
	}
	return nil
}

func parseSSHFormPort(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	n, err := parseFormInt("port", raw)
	if err != nil {
		return 0, err
	}
	if n < minSSHFormPort || n > maxSSHFormPort {
		return 0, fmt.Errorf("port %d", n)
	}
	return n, nil
}
