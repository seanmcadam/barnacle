// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package preflight checks an SSH monitor before it is saved
// (requirement 5.5.2).
//
// Each step returns pass, warn, fail, or info. A fail blocks the save.
// A warn blocks until the operator acknowledges it. Info does not block.
// The parsers are the same ones the collector uses. A changed host key
// fails and the previous pin is kept.
package preflight

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/parse"
	gossh "golang.org/x/crypto/ssh"
)

const (
	// StatusPass is a check that succeeded.
	StatusPass Status = "pass"
	// StatusWarn blocks a save until it is acknowledged.
	StatusWarn Status = "warn"
	// StatusFail blocks a save.
	StatusFail Status = "fail"
	// StatusInfo does not block a save.
	StatusInfo Status = "info"
)

// ErrRefused is returned by AllowSave when the report cannot be saved.
var ErrRefused = errors.New("preflight: save refused")

// Status is pass, warn, fail, or info.
type Status string

// Check is one preflight step.
type Check struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

// Report is the structured result. Pin is the fingerprint to store when
// the host key was accepted. On a mismatch Pin is the previous value.
type Report struct {
	Checks []Check `json:"checks"`
	Pin    string  `json:"pin,omitempty"`
}

// Request is one preflight. Public, when set, is included in the login
// hint as an authorized_keys line. It is not a private key.
type Request struct {
	Address string
	Port    int
	User    string
	Profile string
	Signer  gossh.Signer
	Pinned  string
	Public  string
	From    string
	SMART   bool
	Timeout time.Duration
}

// AllowSave reports whether a monitor with this report may be written.
// acknowledge must be true when the report contains a warning. Info does
// not block. Any fail refuses the save.
func AllowSave(report Report, acknowledge bool) error {
	fail, warn := false, false
	for _, check := range report.Checks {
		switch check.Status {
		case StatusFail:
			fail = true
		case StatusWarn:
			warn = true
		}
	}
	if len(report.Checks) == 0 {
		return fmt.Errorf("%w: no checks", ErrRefused)
	}
	if fail {
		return fmt.Errorf("%w: a check failed", ErrRefused)
	}
	if warn && !acknowledge {
		return fmt.Errorf("%w: acknowledge the warning", ErrRefused)
	}
	return nil
}

// Run executes the checks. A connection or parser problem is a failed
// check, not a Go error, so the caller can show the report. A Go error
// means the request itself is invalid or the context was cancelled.
func Run(ctx context.Context, runner ssh.Runner, req Request) (Report, error) {
	if runner == nil || req.Signer == nil {
		return Report{}, errors.New("preflight: runner and signer are required")
	}
	if req.User == "" || req.Address == "" {
		return Report{}, errors.New("preflight: user and address are required")
	}
	osCmd, err := ssh.OSCommand(req.Profile)
	if err != nil {
		return Report{}, err
	}
	rootCmd, err := ssh.RootCommand(req.Profile)
	if err != nil {
		return Report{}, err
	}
	sections, err := ssh.PollSections(req.Profile)
	if err != nil {
		return Report{}, err
	}
	steps := []step{
		{name: "os", command: osCmd},
		{name: "root", command: rootCmd},
	}
	for _, section := range sections {
		steps = append(steps, step{name: "command:" + section.Name, command: section.Command, section: section.Name})
	}
	if req.SMART {
		steps = append(steps,
			step{name: "smart-version", command: ssh.SmartVersionCommand(req.Profile)},
			step{name: "smart-scan", command: ssh.SmartScanCommand(req.Profile)},
		)
	}
	steps = append(steps, step{name: "shell", command: ssh.ShellProbe()})

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	port := req.Port
	if port == 0 {
		port = 22
	}
	phaseCtx, cancel := context.WithTimeout(ctx, timeout)
	commands := make([]string, len(steps))
	for i, st := range steps {
		commands[i] = st.command
	}
	dial := ssh.Dial{
		Address: req.Address, Port: port, User: req.User,
		Signer: req.Signer, Timeout: timeout, Pinned: req.Pinned,
	}
	res, err := runner.Run(phaseCtx, dial, commands)
	cancel()
	if ctx.Err() != nil {
		return Report{}, ctx.Err()
	}
	if errors.Is(err, ssh.ErrHostKey) {
		return Report{
			Pin: req.Pinned,
			Checks: []Check{{
				Name:   "hostkey",
				Status: StatusFail,
				Detail: fmt.Sprintf("presented %s does not match pinned %s", res.HostKey, req.Pinned),
				Hint:   "The host key changed. The saved pin was kept. Confirm the machine, then clear the pin to trust the new key.",
			}},
		}, nil
	}
	if errors.Is(err, ssh.ErrUnconfirmed) {
		return Report{
			Pin: res.HostKey,
			Checks: []Check{{
				Name:   "hostkey",
				Status: StatusFail,
				Detail: "presented " + res.HostKey,
				Hint:   "Confirm this SHA256 fingerprint matches the host, then resubmit with that fingerprint before the pin is stored.",
			}},
		}, nil
	}
	if err != nil {
		return Report{Checks: []Check{loginFail(req, err)}}, nil
	}
	if len(res.Commands) != len(steps) {
		return Report{Checks: []Check{loginFail(req, errors.New("ssh: short response"))}}, nil
	}
	report := Report{Pin: res.HostKey}
	report.Checks = append(report.Checks,
		Check{Name: "login", Status: StatusPass, Detail: "key login succeeded"},
		Check{Name: "hostkey", Status: StatusPass, Detail: "confirmed " + res.HostKey},
	)
	var scan []parse.SmartDevice
	for i, st := range steps {
		cmd := res.Commands[i]
		switch {
		case st.name == "os":
			report.Checks = append(report.Checks, osCheck(req.Profile, st.command, cmd))
		case st.name == "root":
			report.Checks = append(report.Checks, rootCheck(req.Profile, cmd))
		case st.section != "":
			report.Checks = append(report.Checks, sectionCheck(st.section, st.command, cmd))
		case st.name == "smart-version":
			report.Checks = append(report.Checks, versionCheck(req, cmd))
		case st.name == "smart-scan":
			check, devs := scanCheck(cmd)
			scan = devs
			report.Checks = append(report.Checks, check)
		case st.name == "shell":
			report.Checks = append(report.Checks, shellCheck(req, cmd))
		}
	}
	if req.SMART && len(scan) > 0 {
		diskChecks, err := readDisks(ctx, runner, dial, req, scan, timeout)
		if err != nil {
			return Report{}, err
		}
		report.Checks = append(report.Checks, diskChecks...)
	}
	return report, nil
}

type step struct {
	name    string
	command string
	section string
}

func loginFail(req Request, err error) Check {
	hint := "Install the public key for " + req.User + " and confirm key login works with no password prompt."
	if req.Public != "" {
		if line, lineErr := ssh.AuthorizedLine(req.Public, req.Profile, req.From, req.SMART); lineErr == nil {
			hint = "Install this authorized_keys line: " + strings.TrimSpace(line)
		}
	}
	return Check{Name: "login", Status: StatusFail, Detail: err.Error(), Hint: hint}
}

func osCheck(profile, command string, cmd ssh.CommandResult) Check {
	text := strings.TrimSpace(string(cmd.Output))
	if cmd.Err != nil && text == "" {
		return Check{Name: "os", Status: StatusFail, Detail: cmd.Err.Error(), Hint: "The account must be able to run: " + command}
	}
	if !osMatch(profile, text) {
		return Check{
			Name: "os", Status: StatusFail,
			Detail: fmt.Sprintf("host reported %q", text),
			Hint:   "The selected profile is " + profile + ". Change the profile or the host.",
		}
	}
	return Check{Name: "os", Status: StatusPass, Detail: text}
}

func osMatch(profile, text string) bool {
	switch profile {
	case ssh.ProfileLinux:
		return strings.HasPrefix(text, "Linux")
	case ssh.ProfileMacOS:
		return text == "Darwin" || strings.Contains(text, "Darwin")
	case ssh.ProfileWindows:
		return strings.Contains(strings.ToLower(text), "windows")
	default:
		return false
	}
}

func rootCheck(profile string, cmd ssh.CommandResult) Check {
	text := strings.TrimSpace(string(cmd.Output))
	if cmd.Err != nil && text == "" {
		return Check{Name: "root", Status: StatusFail, Detail: cmd.Err.Error(), Hint: "Allow id -u, or the Windows administrator check, in the command= restriction."}
	}
	root := text == "0"
	if profile == ssh.ProfileWindows {
		root = strings.EqualFold(text, "True")
	}
	if root {
		return Check{
			Name: "root", Status: StatusWarn,
			Detail: "the login is root or an administrator",
			Hint:   "Use a dedicated read-only user. Acknowledge this warning to save anyway.",
		}
	}
	return Check{Name: "root", Status: StatusPass, Detail: "uid " + text}
}

func sectionCheck(name, command string, cmd ssh.CommandResult) Check {
	if err := ssh.ParseSection(name, cmd.Output); err != nil {
		return Check{
			Name: "command:" + name, Status: StatusFail,
			Detail: err.Error(),
			Hint:   "The account must be able to run `" + command + "` and the output must parse.",
		}
	}
	return Check{Name: "command:" + name, Status: StatusPass, Detail: command}
}

func versionCheck(req Request, cmd ssh.CommandResult) Check {
	text := string(cmd.Output)
	major, minor, err := parse.ParseSmartVersion(cmd.Output)
	if err != nil {
		return Check{
			Name: "smart-version", Status: StatusFail,
			Detail: firstLine(text, cmd.Err),
			Hint:   smartHint(req.User, text, cmd.Err),
		}
	}
	if major < 7 {
		return Check{
			Name: "smart-version", Status: StatusFail,
			Detail: fmt.Sprintf("smartctl %d.%d", major, minor),
			Hint:   "Install smartmontools 7 or newer. JSON output needs version 7.",
		}
	}
	if cmd.Err != nil && !versionOKDespiteExit(text) {
		return Check{
			Name: "smart-version", Status: StatusFail,
			Detail: cmd.Err.Error(),
			Hint:   smartHint(req.User, text, cmd.Err),
		}
	}
	return Check{
		Name: "smart-version", Status: StatusPass,
		Detail: fmt.Sprintf("smartctl %d.%d via %s", major, minor, ssh.SmartVersionCommand(req.Profile)),
	}
}

func versionOKDespiteExit(text string) bool {
	lower := strings.ToLower(text)
	return !strings.Contains(lower, "password") && !strings.Contains(lower, "askpass")
}

func scanCheck(cmd ssh.CommandResult) (Check, []parse.SmartDevice) {
	devs, err := parse.ParseSmartScan(cmd.Output)
	if err != nil {
		return Check{Name: "smart-scan", Status: StatusFail, Detail: err.Error(), Hint: "Install smartmontools and confirm smartctl --scan-open -j lists a disk."}, nil
	}
	if len(devs) == 0 {
		return Check{Name: "smart-scan", Status: StatusFail, Detail: "smartctl --scan-open found no disks", Hint: "Check that a disk is visible to smartctl and the sudoers entry allows it."}, nil
	}
	names := make([]string, len(devs))
	for i, dev := range devs {
		names[i] = dev.Name
	}
	return Check{Name: "smart-scan", Status: StatusPass, Detail: strings.Join(names, ", ")}, devs
}

func readDisks(ctx context.Context, runner ssh.Runner, dial ssh.Dial, req Request, devs []parse.SmartDevice, timeout time.Duration) ([]Check, error) {
	checks := make([]Check, len(devs))
	commands := make([]string, 0, len(devs))
	index := make([]int, 0, len(devs))
	for i, dev := range devs {
		cmd, err := ssh.SmartDiskCommand(req.Profile, dev.Name, dev.Type)
		if err != nil {
			checks[i] = Check{Name: "smart:" + dev.Name, Status: StatusFail, Detail: err.Error(), Hint: "The device path was not a /dev name."}
			continue
		}
		commands = append(commands, cmd)
		index = append(index, i)
	}
	if len(commands) == 0 {
		return compactChecks(checks), nil
	}
	budget := timeout * time.Duration(len(commands))
	diskDial := dial
	diskDial.Timeout = budget
	diskCtx, cancel := diskPhaseContext(ctx, budget)
	defer cancel()
	res, err := runner.Run(diskCtx, diskDial, commands)
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	for n, i := range index {
		dev := devs[i]
		cmd := commands[n]
		if n >= len(res.Commands) {
			detail := "no output"
			runErr := err
			if err != nil {
				detail = err.Error()
			}
			checks[i] = Check{Name: "smart:" + dev.Name, Status: StatusFail, Detail: detail, Hint: smartHint(req.User, "", runErr)}
			continue
		}
		disk, parseErr := parse.ParseSmartctl(res.Commands[n].Output)
		if parseErr != nil {
			checks[i] = Check{Name: "smart:" + dev.Name, Status: StatusFail, Detail: parseErr.Error(), Hint: "smartctl -j -a -n standby must print JSON."}
			continue
		}
		if disk.Skipped != "" {
			checks[i] = Check{Name: "smart:" + dev.Name, Status: StatusPass, Detail: "skipped, disk in " + disk.Skipped}
			continue
		}
		checks[i] = Check{Name: "smart:" + dev.Name, Status: StatusPass, Detail: cmd}
	}
	return compactChecks(checks), nil
}

func compactChecks(checks []Check) []Check {
	out := make([]Check, 0, len(checks))
	for _, check := range checks {
		if check.Name == "" {
			continue
		}
		out = append(out, check)
	}
	return out
}

// diskPhaseContext gives SMART disk reads their own budget. The opening
// preflight session may already have used the request timeout, and a
// parent deadline from that session must not cancel the disk reads.
// A canceled parent still stops the disk phase.
func diskPhaseContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), timeout)
	stop := context.AfterFunc(parent, func() {
		if errors.Is(parent.Err(), context.Canceled) {
			cancel()
		}
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

func shellCheck(req Request, cmd ssh.CommandResult) Check {
	text := strings.ToLower(string(cmd.Output))
	if cmd.Err != nil {
		text += " " + strings.ToLower(cmd.Err.Error())
	}
	hint := "Restrict the key with command= to the monitoring commands."
	if req.Public != "" {
		if line, err := ssh.AuthorizedLine(req.Public, req.Profile, req.From, req.SMART); err == nil {
			hint = "Use this authorized_keys line: " + strings.TrimSpace(line)
		}
	}
	if cmd.Err == nil {
		return Check{Name: "shell", Status: StatusInfo, Detail: "shell can run commands outside the monitoring set", Hint: hint}
	}
	if strings.Contains(text, "not found") || strings.Contains(text, "exit status 127") {
		return Check{Name: "shell", Status: StatusInfo, Detail: "shell tried to run a command outside the monitoring set", Hint: hint}
	}
	return Check{Name: "shell", Status: StatusPass, Detail: "no shell beyond the monitoring commands"}
}

func smartHint(user, output string, err error) string {
	text := strings.ToLower(output)
	if err != nil {
		text += " " + strings.ToLower(err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(text, "deadline exceeded") || strings.Contains(text, "i/o timeout") {
		return "The SMART check timed out. Retry preflight after the host and disks respond."
	}
	line := ssh.SudoersLine(user)
	if strings.Contains(text, "password") || strings.Contains(text, "askpass") || strings.Contains(text, "terminal is required") {
		return "sudo asked for a password. Add this sudoers line: " + line
	}
	if strings.Contains(text, "not found") || strings.Contains(text, "no such file") {
		return "Install the smartmontools package. The sudoers line is: " + line
	}
	return "Allow non-interactive smartctl. The sudoers line is: " + line
}

func firstLine(text string, err error) string {
	text = strings.TrimSpace(text)
	if text == "" && err != nil {
		return err.Error()
	}
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		return text[:i]
	}
	if text == "" {
		return "smartctl version was not found"
	}
	return text
}
