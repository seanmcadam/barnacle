// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"fmt"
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
		smartDiskPrefix + "-d sat /dev/sdb",
		smartDiskPrefix + "-d sat,12 /dev/sdb",
		smartDiskPrefix + "-d nvme /dev/nvme0",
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
	for _, cmd := range []string{
		smartDiskPrefix + "-d sat;id /dev/sda",
		smartDiskPrefix + "-d sat /dev/sda;id",
		smartDiskPrefix + "-d $(id) /dev/sda",
		smartDiskPrefix + "-d sat /dev/sda extra",
		smartDiskPrefix + "-d sat /dev/../etc/passwd",
		smartDiskPrefix + "-d -sat /dev/sda",
	} {
		out = runForce(t, script, cmd)
		if !strings.Contains(out, "denied") {
			t.Fatalf("device type injection was allowed: %q\n%s", cmd, out)
		}
	}
	parts := Split([]byte(batchOutput(sections)), sections)
	if err := ParseSection("loadavg", parts["loadavg"]); err != nil {
		t.Fatal(err)
	}
}

func TestSmartDiskCommandKeepsScanType(t *testing.T) {
	t.Run("an empty type omits -d and a scan type is passed through", func(t *testing.T) {
		plain, err := SmartDiskCommand(ProfileLinux, "/dev/sda", "")
		if err != nil {
			t.Fatal(err)
		}
		if plain != smartDiskPrefix+"/dev/sda" || strings.Contains(plain, "-d ") {
			t.Fatalf("plain %s", plain)
		}
		sat, err := SmartDiskCommand(ProfileLinux, "/dev/sdb", "sat")
		if err != nil {
			t.Fatal(err)
		}
		if sat != smartDiskPrefix+"-d sat /dev/sdb" {
			t.Fatalf("sat %s", sat)
		}
		layered, err := SmartDiskCommand(ProfileLinux, "/dev/sdb", "sat,12")
		if err != nil || !strings.Contains(layered, "-d sat,12 ") {
			t.Fatalf("layered %s %v", layered, err)
		}
		win, err := SmartDiskCommand(ProfileWindows, `\\.\PhysicalDrive0`, "sat")
		if err != nil {
			t.Fatal(err)
		}
		if win != winSmartPrefix+"-d sat "+`\\.\PhysicalDrive0` {
			t.Fatalf("windows %s", win)
		}
		omitted, err := SmartDiskCommand(ProfileWindows, `\\.\PhysicalDrive1`, "")
		if err != nil || strings.Contains(omitted, "-d ") {
			t.Fatalf("windows plain %s %v", omitted, err)
		}
		for _, bad := range []string{"sat;id", "$(id)", "-sat", "sat id", "sat/../x", "`id`"} {
			if _, err := SmartDiskCommand(ProfileLinux, "/dev/sda", bad); err == nil {
				t.Fatalf("accepted %q", bad)
			}
		}
	})

	t.Run("the forced command allows -d on macOS and validates it on Windows", func(t *testing.T) {
		for _, profile := range []string{ProfileLinux, ProfileMacOS} {
			script, err := ForceCommand(profile, true)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(script, "-d ") || strings.Contains(script, "\n") {
				t.Fatalf("%s script %s", profile, script)
			}
		}
		script, err := ForceCommand(ProfileWindows, true)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(script, "smartctl -j -a -n standby -d ") || strings.Contains(script, "iex") {
			t.Fatalf("windows %s", script)
		}
		if !strings.HasPrefix(script, `powershell.exe -NoProfile -NonInteractive -Command "`) {
			t.Fatalf("windows shell %s", script)
		}
		plain, err := ForceCommand(ProfileLinux, false)
		if err != nil || strings.Contains(plain, "smartctl") {
			t.Fatalf("smart off %s %v", plain, err)
		}
	})
}

func TestSplitDropsDFWarningKeepsInterface(t *testing.T) {
	sections := []Section{{Name: "netdev", Command: cmdNet}, {Name: "df", Command: cmdDF}}
	out := []byte(Marker("netdev") + "\n" +
		"  df: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n" +
		"df: /run/user/1000/gvfs: Transport endpoint is not connected\n" +
		Marker("df") + "\n" +
		"Filesystem 1024-blocks Used Available Capacity Mounted on\n" +
		"/dev/sda1 1000 400 500 45% /\n" +
		"df: /run/user/1000/gvfs: Transport endpoint is not connected\n")
	parts := Split(out, sections)
	netdev := string(parts["netdev"])
	if !strings.Contains(netdev, "df: 1000") || strings.Contains(netdev, "Transport endpoint") {
		t.Fatalf("netdev %q", netdev)
	}
	df := string(parts["df"])
	if !strings.Contains(df, "/dev/sda1") || strings.Contains(df, "Transport endpoint") {
		t.Fatalf("df %q", df)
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

func TestUnixForceRejectsDeviceTraversal(t *testing.T) {
	denied := []string{
		"/dev/../etc/hostname",
		"/dev/../../etc/passwd",
		"/dev/foo/../../etc/shadow",
		"/dev//etc/hostname",
		"/dev/sda//extra",
		"/dev/./../../etc/hostname",
	}
	allowed := []string{
		"/dev/sda",
		"/dev/nvme0n1",
		"/dev/disk/by-id/wwn-0x1",
		"/dev/./sda",
	}
	for _, profile := range []string{ProfileLinux, ProfileMacOS} {
		script, err := ForceCommand(profile, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, dev := range denied {
			if err := ValidDevice(dev); err == nil {
				t.Fatalf("ValidDevice accepted %s", dev)
			}
			out := runForce(t, script, smartDiskPrefix+dev)
			if !strings.Contains(out, "denied") {
				t.Fatalf("%s allowed %s\n%s", profile, dev, out)
			}
		}
		for _, dev := range allowed {
			if err := ValidDevice(dev); err != nil {
				t.Fatalf("ValidDevice rejected %s: %v", dev, err)
			}
			out := runForce(t, script, smartDiskPrefix+dev)
			if strings.Contains(out, "denied") {
				t.Fatalf("%s denied %s\n%s", profile, dev, out)
			}
		}
	}
}

func TestWindowsForceRejectsInjection(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTheLineOnly barnacle"
	force, err := ForceCommand(ProfileWindows, true)
	if err != nil {
		t.Fatal(err)
	}
	const prefix = `powershell.exe -NoProfile -NonInteractive -Command "`
	if !strings.HasPrefix(force, prefix) || !strings.HasSuffix(force, `"`) || strings.Count(force, `"`) != 2 {
		t.Fatalf("cmd wrapper %s", force)
	}
	if strings.HasSuffix(force, `\""`) || strings.Contains(force, "iex") || strings.Contains(force, "Invoke-Expression") {
		t.Fatalf("unsafe wrapper %s", force)
	}
	if len(force) > 7500 {
		t.Fatalf("command= is %d bytes", len(force))
	}
	inner := force[len(prefix) : len(force)-1]
	if strings.ContainsAny(inner, "\"\r\n%") {
		t.Fatal("cmd.exe would split or expand the script")
	}
	if !strings.Contains(inner, "& smartctl -j -a -n standby $rest") || !strings.Contains(inner, "& smartctl -j -a -n standby -d $t $d") {
		t.Fatal("smartctl is not invoked with validated arguments")
	}
	if !strings.Contains(inner, ".Contains('..')") || !strings.Contains(inner, ".Contains('//')") {
		t.Fatal("device traversal checks missing")
	}
	line, err := AuthorizedLine(pub, ProfileWindows, "192.0.2.10", true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CommandOf(line)
	if err != nil {
		t.Fatal(err)
	}
	if got != force || !strings.Contains(line, `from="192.0.2.10"`) {
		t.Fatal("authorized_keys round trip changed the forced command")
	}
	plain, err := ForceCommand(ProfileWindows, false)
	if err != nil || strings.Contains(plain, "smartctl") || strings.Contains(plain, "iex") {
		t.Fatalf("smart off %s %v", plain, err)
	}

	cmds, err := allowedExact(ProfileWindows, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, cmd := range cmds {
		expr := psExpr(cmd)
		if strings.Contains(expr, `"`) {
			t.Fatalf("psExpr quoted %q", cmd)
		}
		if back, err := evalPSExpr(expr); err != nil || back != cmd {
			t.Fatalf("psExpr %q -> %q %v", cmd, back, err)
		}
		assign, clause, err := windowsClause(i, cmd)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(assign, `"`) || strings.Contains(clause, "iex") || strings.Contains(clause, "$c") {
			t.Fatalf("clause uses the raw command\n%s\n%s", assign, clause)
		}
	}
}

func TestWindowsForceScript(t *testing.T) {
	bin, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; Windows forced-command execution not run")
	}
	const prefix = `powershell.exe -NoProfile -NonInteractive -Command "`
	force, err := ForceCommand(ProfileWindows, true)
	if err != nil {
		t.Fatal(err)
	}
	inner := force[len(prefix) : len(force)-1]
	plain, err := ForceCommand(ProfileWindows, false)
	if err != nil {
		t.Fatal(err)
	}
	poll, _, _, err := PollCommand(ProfileWindows)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		poll,
		`smartctl --version`,
		`smartctl --scan-open -j`,
		`smartctl -j -a -n standby \\.\PhysicalDrive0`,
		`smartctl -j -a -n standby /dev/sda`,
		`smartctl -j -a -n standby -d sat \\.\PhysicalDrive0`,
		`smartctl -j -a -n standby -d sat,12 /dev/nvme0`,
	} {
		out := runWindows(t, bin, inner, cmd)
		if strings.Contains(out, "denied") || strings.Contains(out, "ParserError") || strings.Contains(out, "ParseException") {
			t.Fatalf("allowed command rejected: %q\n%s", cmd, out)
		}
	}
	for _, cmd := range []string{
		`smartctl -j -a -n standby \\.\PhysicalDrive0; Write-Output pwned`,
		`smartctl -j -a -n standby \\.\PhysicalDrive0 | Write-Output pwned`,
		`smartctl -j -a -n standby \\.\PhysicalDrive0 & Write-Output pwned`,
		`smartctl -j -a -n standby $(Write-Output pwned)`,
		`smartctl -j -a -n standby /dev/../etc/hostname`,
		`smartctl -j -a -n standby /dev//sda`,
		`smartctl -j -a -n standby /dev/`,
		`smartctl -j -a -n standby \\.\PhysicalDrive0 extra`,
		`smartctl -j -a -n standby -d sat;id \\.\PhysicalDrive0`,
		`smartctl -j -a -n standby -d $(id) \\.\PhysicalDrive0`,
		`smartctl -j -a -n standby -d sat /dev/../etc/passwd`,
		`smartctl -j -a -n standby -d .. \\.\PhysicalDrive0`,
		`id`,
	} {
		out := runWindows(t, bin, inner, cmd)
		if strings.TrimSpace(out) != "denied" || strings.Contains(out, "pwned") {
			t.Fatalf("injection was not denied: %q\n%s", cmd, out)
		}
	}
	off := runWindows(t, bin, plain[len(prefix):len(plain)-1], `smartctl -j -a -n standby \\.\PhysicalDrive0`)
	if strings.TrimSpace(off) != "denied" {
		t.Fatalf("smart off allowed a disk command: %s", off)
	}
}

func evalPSExpr(expr string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(expr); {
		if strings.HasPrefix(expr[i:], "[char]34") {
			b.WriteByte('"')
			i += len("[char]34")
			continue
		}
		if expr[i] == '+' {
			i++
			continue
		}
		if expr[i] != '\'' {
			return "", fmt.Errorf("ps expr at %q", expr[i:])
		}
		i++
		for i < len(expr) {
			if expr[i] == '\'' {
				if i+1 < len(expr) && expr[i+1] == '\'' {
					b.WriteByte('\'')
					i += 2
					continue
				}
				i++
				break
			}
			b.WriteByte(expr[i])
			i++
		}
	}
	return b.String(), nil
}

func runForce(t *testing.T, script, command string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(cmd.Environ(), "SSH_ORIGINAL_COMMAND="+command)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func runWindows(t *testing.T, bin, script, command string) string {
	t.Helper()
	cmd := exec.Command(bin, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(cmd.Environ(), "SSH_ORIGINAL_COMMAND="+command)
	out, _ := cmd.CombinedOutput()
	return string(out)
}
