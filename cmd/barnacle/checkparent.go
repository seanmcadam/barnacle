// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
)

// checkParent is the scheduler stand-in for a check-only target.
// It is not polled. Its up/down state follows the target's liveness
// checks, so a dependent collector can see the same down state the
// pages see from those check outages.
type checkParent struct {
	name    string
	ip      string
	members []string
}

func (c checkParent) Name() string { return c.name }

func (c checkParent) Identity() string { return c.ip }

func (c checkParent) Members() []string { return c.members }

func (c checkParent) Collect(context.Context) (collect.Result, error) {
	return collect.Result{Success: true}, nil
}

func checkParentFor(target config.Target, ip string) checkParent {
	var members []string
	for _, check := range target.Checks {
		if check.Liveness {
			members = append(members, check.Name)
		}
	}
	return checkParent{name: target.ScheduleName(), ip: ip, members: members}
}
