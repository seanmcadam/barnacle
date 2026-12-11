// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAuthorizedLineProfiles(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTheLineOnly barnacle"
	for _, profile := range []string{ProfileLinux, ProfileMacOS, ProfileWindows} {
		line, err := AuthorizedLine(pub, profile, "", true)
		if err != nil {
			t.Fatalf("%s: %v", profile, err)
		}
		if !strings.Contains(line, "command=") || strings.Contains(line, "PRIVATE") {
			t.Fatalf("%s line %s", profile, line)
		}
	}
}

func TestForceCommandAllowsMonitoring(t *testing.T) {
	line, err := AuthorizedLine("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTheLineOnly barnacle", ProfileLinux, "192.0.2.10", true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "command=") || !strings.Contains(line, `from="192.0.2.10"`) || !strings.HasPrefix(strings.TrimSpace(line[strings.Index(line, "ssh-ed25519"):]), "ssh-ed25519 ") {
		t.Fatalf("line %s", line)
	}
	if strings.Contains(line, "PRIVATE") {
		t.Fatal("private key in the line")
	}
	script, err := CommandOf(line)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "-n standby") || !strings.Contains(script, "-j") {
		t.Fatal("smartctl argv missing from the restriction")
	}
	allowed := []string{
		cmdUname,
		cmdID,
		cmdLoad,
		cmdStat,
		cmdMem,
		cmdNet,
		cmdDF,
		cmdSmartVersion,
		cmdSmartScan,
		smartDiskPrefix + "/dev/sda",
	}
	batch, sections, batched, err := PollCommand(ProfileLinux)
	if err != nil || !batched {
		t.Fatal(err)
	}
	allowed = append(allowed, batch)
	for _, cmd := range allowed {
		out := runForce(t, script, cmd)
		if strings.Contains(out, "denied") {
			t.Fatalf("denied %q\n%s", cmd, out)
		}
	}
	out := runForce(t, script, ShellProbe())
	if !strings.Contains(out, "denied") {
		t.Fatalf("probe was allowed: %s", out)
	}
	out = runForce(t, script, smartDiskPrefix+"/dev/sda;id")
	if !strings.Contains(out, "denied") {
		t.Fatalf("injection was allowed: %s", out)
	}
	parts := Split([]byte(batchOutput(sections)), sections)
	if err := ParseSection("loadavg", parts["loadavg"]); err != nil {
		t.Fatal(err)
	}
}

func batchOutput(sections []Section) string {
	var b strings.Builder
	for _, s := range sections {
		b.WriteString(Marker(s.Name))
		b.WriteByte('\n')
		switch s.Name {
		case "loadavg":
			b.WriteString("0.1 0.2 0.3 1/2 3\n")
		default:
			b.WriteString("x\n")
		}
	}
	return b.String()
}

func runForce(t *testing.T, script, command string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(cmd.Environ(), "SSH_ORIGINAL_COMMAND="+command)
	out, _ := cmd.CombinedOutput()
	return string(out)
}
