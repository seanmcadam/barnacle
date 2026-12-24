// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/secret"
)

// ErrSudo means sudo -S did not accept the command. The password is not
// part of the error.
var ErrSudo = errors.New("ssh: sudo failed")

// ErrWindows means Install does not write administrators_authorized_keys.
var ErrWindows = errors.New("ssh: installing a key on Windows is not supported yet")

// InstallRequest is one password session that installs a monitoring key.
// Password is used for the SSH login and, when needed, for sudo -S on
// stdin. It is wiped before Install returns. Line is the authorized_keys
// line, including the command= restriction.
type InstallRequest struct {
	Address     string
	Port        int
	LoginUser   string
	Password    []byte
	MonitorUser string
	Profile     string
	Line        string
	SMART       bool
	Pinned      string
	Timeout     time.Duration
}

// InstallResult is the host key pin from the password session.
// On a mismatch Install returns ErrHostKey and Pin is the previous pin.
type InstallResult struct {
	Pin string
}

// Install logs in once with the password, installs Line into the
// monitoring account's authorized_keys, and, when SMART is set, installs
// a sudoers drop-in for smartctl. The same line is not appended twice.
// Windows returns ErrWindows and does not dial.
func Install(ctx context.Context, runner PasswordRunner, req InstallRequest) (result InstallResult, err error) {
	defer secret.Wipe(req.Password)
	if runner == nil {
		return InstallResult{}, errors.New("ssh: no password runner")
	}
	if req.Profile == ProfileWindows {
		return InstallResult{}, ErrWindows
	}
	if req.Profile != ProfileLinux && req.Profile != ProfileMacOS {
		return InstallResult{}, fmt.Errorf("ssh: profile %q", req.Profile)
	}
	if err := safeUser(req.LoginUser); err != nil || safeUser(req.MonitorUser) != nil {
		return InstallResult{}, errors.New("ssh: user")
	}
	if strings.TrimSpace(req.Line) == "" {
		return InstallResult{}, errors.New("ssh: empty authorized_keys line")
	}
	if len(req.Password) == 0 {
		return InstallResult{}, ErrAuth
	}
	specs, err := installCommandSpecs(req.LoginUser, req.MonitorUser, req.SMART, req.Line)
	if err != nil {
		return InstallResult{}, err
	}
	commands := make([]Command, len(specs))
	for i, spec := range specs {
		commands[i] = Command{Text: spec.Text}
		if spec.Sudo {
			commands[i].Stdin = append([]byte(nil), req.Password...)
			commands[i].Stdin = append(commands[i].Stdin, '\n')
		}
	}
	defer func() {
		for i := range commands {
			secret.Wipe(commands[i].Stdin)
		}
	}()
	port := req.Port
	if port == 0 {
		port = 22
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	res, err := runner.Run(ctx, PasswordDial{
		Address: req.Address, Port: port, User: req.LoginUser,
		Password: req.Password, Timeout: timeout, Pinned: req.Pinned,
	}, commands)
	result.Pin = req.Pinned
	if res.HostKey != "" && req.Pinned == "" {
		result.Pin = res.HostKey
	}
	if res.HostKey != "" && req.Pinned != "" && err == nil {
		result.Pin = res.HostKey
	}
	if err != nil {
		if errors.Is(err, ErrHostKey) {
			result.Pin = req.Pinned
			return result, ErrHostKey
		}
		if errors.Is(err, ErrUnconfirmed) {
			result.Pin = res.HostKey
			return result, ErrUnconfirmed
		}
		if errors.Is(err, ErrAuth) {
			return result, ErrAuth
		}
		return result, scrubError(err, req.Password)
	}
	for i, cmd := range res.Commands {
		out := scrubBytes(cmd.Output, req.Password)
		if cmd.Err != nil {
			if i < len(specs) && specs[i].Sudo {
				return result, fmt.Errorf("%w", ErrSudo)
			}
			detail := ""
			if cmd.Err != nil {
				detail = scrub(cmd.Err.Error(), req.Password)
			}
			if len(out) > 0 {
				detail = scrub(string(out), req.Password)
			}
			return result, fmt.Errorf("ssh: key install failed: %s", oneLine(detail))
		}
	}
	if res.HostKey != "" {
		result.Pin = res.HostKey
	}
	return result, nil
}

type installCommand struct {
	Text string
	Sudo bool
}

func installCommandSpecs(login, monitor string, smart bool, line string) ([]installCommand, error) {
	key, err := keyScript(line)
	if err != nil {
		return nil, err
	}
	var cmds []installCommand
	switch login {
	case monitor:
		cmds = append(cmds, installCommand{Text: shellWrap(key)})
	case "root":
		cmds = append(cmds, installCommand{Text: suWrap(monitor, key)})
	default:
		cmds = append(cmds, installCommand{Text: sudoUserWrap(monitor, key), Sudo: true})
	}
	if !smart {
		return cmds, nil
	}
	sudoers, err := sudoersScript(monitor)
	if err != nil {
		return nil, err
	}
	if login == "root" {
		cmds = append(cmds, installCommand{Text: shellWrap(sudoers)})
	} else {
		cmds = append(cmds, installCommand{Text: sudoRootWrap(sudoers), Sudo: true})
	}
	return cmds, nil
}

func keyScript(line string) (string, error) {
	line = strings.TrimRight(line, "\r\n")
	if strings.ContainsAny(line, "\r\n") {
		return "", errors.New("ssh: authorized_keys line")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(line))
	return fmt.Sprintf(`set -eu
umask 077
line=$(printf '%%s' '%s' | (base64 -d 2>/dev/null || base64 -D))
cd
mkdir -p .ssh
chmod 700 .ssh
touch .ssh/authorized_keys
chmod 600 .ssh/authorized_keys
if grep -qxF -e "$line" .ssh/authorized_keys; then
  echo present
else
  printf '%%s\n' "$line" >> .ssh/authorized_keys
  echo added
fi
`, b64), nil
}

func sudoersScript(user string) (string, error) {
	if err := safeUser(user); err != nil {
		return "", err
	}
	name := sudoersName(user)
	line := SudoersLine(user)
	return fmt.Sprintf(`set -eu
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
printf '%%s\n' '%s' > "$tmp"
visudo -cf "$tmp"
dest=/etc/sudoers.d/%s
if [ -f "$dest" ] && cmp -s "$tmp" "$dest"; then
  chmod 0440 "$dest"
  echo sudoers-present
  exit 0
fi
cp "$tmp" "$dest"
if ! chown root:root "$dest" 2>/dev/null; then
  chown root:wheel "$dest"
fi
chmod 0440 "$dest"
echo sudoers-added
`, line, name), nil
}

func shellWrap(script string) string {
	return "sh -c " + quote(decodeAndRun(script))
}

func suWrap(user, script string) string {
	return "su -s /bin/sh " + user + " -c " + quote(decodeAndRun(script))
}

func sudoUserWrap(user, script string) string {
	return "sudo -S -p '' -H -u " + user + " sh -c " + quote(decodeAndRun(script))
}

func sudoRootWrap(script string) string {
	return "sudo -S -p '' sh -c " + quote(decodeAndRun(script))
}

func decodeAndRun(script string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(script))
	return fmt.Sprintf("printf '%%s' '%s' | (base64 -d 2>/dev/null || base64 -D) | sh", b64)
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sudoersName(user string) string {
	var b strings.Builder
	b.WriteString("barnacle-smartctl-")
	for _, r := range user {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func safeUser(user string) error {
	if user == "" || len(user) > 64 || user == "." || user == ".." || strings.Contains(user, "..") {
		return errors.New("ssh: user")
	}
	for _, r := range user {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return errors.New("ssh: user")
		}
	}
	return nil
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
