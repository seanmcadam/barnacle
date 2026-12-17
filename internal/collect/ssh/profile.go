// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

const (
	// ProfileLinux reads /proc and df -P.
	ProfileLinux = "linux"
	// ProfileMacOS reads sysctl, vm_stat, df, and netstat -ib.
	ProfileMacOS = "macos"
	// ProfileWindows reads PowerShell Get-CimInstance.
	ProfileWindows = "windows"

	cmdUname = "uname -s"
	cmdID    = "id -u"
	cmdProbe = "barnacle-shell-probe"
	cmdLoad  = "cat /proc/loadavg"
	cmdStat  = "cat /proc/stat"
	cmdMem   = "cat /proc/meminfo"
	cmdNet   = "cat /proc/net/dev"
	// cmdDF stays `df -P`. The authorized_keys command= restriction matches
	// that string exactly, so adding -k would reject keys already installed.
	// GNU df -P counts 1024-byte blocks and BSD df -P counts 512-byte blocks.
	// ParseDF reads the block size from the header.
	cmdDF           = "df -P"
	cmdSysctl       = "sysctl -n hw.ncpu hw.memsize hw.pagesize vm.loadavg"
	cmdVM           = "vm_stat"
	cmdNetstat      = "netstat -ib"
	cmdSmartVersion = "sudo -n /usr/sbin/smartctl --version"
	cmdSmartScan    = "sudo -n /usr/sbin/smartctl --scan-open -j"
	smartDiskPrefix = "sudo -n /usr/sbin/smartctl -j -a -n standby "

	winSmartVersion = "smartctl --version"
	winSmartScan    = "smartctl --scan-open -j"
	winSmartPrefix  = "smartctl -j -a -n standby "

	winCaption = `powershell.exe -NoProfile -NonInteractive -Command "Write-Output (Get-CimInstance -ClassName Win32_OperatingSystem).Caption"`
	winAdmin   = `powershell.exe -NoProfile -NonInteractive -Command "Write-Output ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"`
)

// Section is one remote command and the parser that reads it.
type Section struct {
	Name    string
	Command string
}

// ShellProbe is the command that is not part of monitoring.
// A normal shell runs it or reports that it is missing. A command=
// restriction prints "denied" and exits.
func ShellProbe() string { return cmdProbe }

// OSCommand prints the remote operating system.
func OSCommand(profile string) (string, error) {
	switch profile {
	case ProfileLinux, ProfileMacOS:
		return cmdUname, nil
	case ProfileWindows:
		return winCaption, nil
	default:
		return "", fmt.Errorf("ssh: profile %q", profile)
	}
}

// RootCommand prints 0 for uid 0, or True when the Windows user is an administrator.
func RootCommand(profile string) (string, error) {
	switch profile {
	case ProfileLinux, ProfileMacOS:
		return cmdID, nil
	case ProfileWindows:
		return winAdmin, nil
	default:
		return "", fmt.Errorf("ssh: profile %q", profile)
	}
}

// PollSections are the commands one poll runs, in order.
func PollSections(profile string) ([]Section, error) {
	switch profile {
	case ProfileLinux:
		return []Section{
			{Name: "loadavg", Command: cmdLoad},
			{Name: "stat", Command: cmdStat},
			{Name: "meminfo", Command: cmdMem},
			{Name: "netdev", Command: cmdNet},
			{Name: "df", Command: cmdDF},
		}, nil
	case ProfileMacOS:
		return []Section{
			{Name: "sysctl", Command: cmdSysctl},
			{Name: "vmstat", Command: cmdVM},
			{Name: "df", Command: cmdDF},
			{Name: "netstat", Command: cmdNetstat},
		}, nil
	case ProfileWindows:
		return []Section{{Name: "cim", Command: cimCommand()}}, nil
	default:
		return nil, fmt.Errorf("ssh: profile %q", profile)
	}
}

// PollCommand is the single remote command for one poll.
// Linux and macOS batch every section. Windows sends the CIM command.
// batched reports whether the output is split on section markers.
func PollCommand(profile string) (command string, sections []Section, batched bool, err error) {
	sections, err = PollSections(profile)
	if err != nil {
		return "", nil, false, err
	}
	if profile == ProfileWindows {
		return sections[0].Command, sections, false, nil
	}
	command, err = Batch(sections)
	if err != nil {
		return "", nil, false, err
	}
	return command, sections, true, nil
}

// SmartVersionCommand is the non-interactive version check.
func SmartVersionCommand(profile string) string {
	if profile == ProfileWindows {
		return winSmartVersion
	}
	return cmdSmartVersion
}

// SmartScanCommand lists disks as JSON.
func SmartScanCommand(profile string) string {
	if profile == ProfileWindows {
		return winSmartScan
	}
	return cmdSmartScan
}

// SmartDiskCommand is `smartctl -j -a -n standby` for one device.
// devType is the type from `smartctl --scan-open` (for example sat).
// An empty devType omits -d, which is the command used when a scan row
// has no type. dev must be a device path. devType, when set, must be a
// safe smartctl device type so it cannot break out of the remote command.
func SmartDiskCommand(profile, dev, devType string) (string, error) {
	if err := ValidDevice(dev); err != nil {
		return "", err
	}
	if err := ValidDeviceType(devType); err != nil {
		return "", err
	}
	prefix := smartDiskPrefix
	if profile == ProfileWindows {
		prefix = winSmartPrefix
	}
	if devType == "" {
		return prefix + dev, nil
	}
	return prefix + "-d " + devType + " " + dev, nil
}

// SudoersLine is the NOPASSWD entry for smartctl only.
func SudoersLine(user string) string {
	return user + " ALL=(root) NOPASSWD: /usr/sbin/smartctl"
}

// ValidDevice accepts /dev names and Windows \\.\PhysicalDriveN paths.
// ".." and "//" are rejected anywhere in a Unix path, including the
// double slash in /dev//etc that sits on the /dev/ prefix boundary.
func ValidDevice(dev string) error {
	if strings.HasPrefix(dev, "/dev/") {
		rest := strings.TrimPrefix(dev, "/dev/")
		if rest == "" || strings.Contains(dev, "..") || strings.Contains(dev, "//") {
			return fmt.Errorf("ssh: device %q", dev)
		}
		for _, r := range rest {
			if !devRune(r) {
				return fmt.Errorf("ssh: device %q", dev)
			}
		}
		return nil
	}
	const win = `\\.\PhysicalDrive`
	if strings.HasPrefix(dev, win) {
		rest := strings.TrimPrefix(dev, win)
		if rest == "" {
			return fmt.Errorf("ssh: device %q", dev)
		}
		for _, r := range rest {
			if r < '0' || r > '9' {
				return fmt.Errorf("ssh: device %q", dev)
			}
		}
		return nil
	}
	return fmt.Errorf("ssh: device %q", dev)
}

// ValidDeviceType accepts an empty type or a smartctl -d type.
// Empty omits -d. A type may contain the commas, dots, and slashes
// smartctl uses (sat,12, megaraid,0, hpt,1/2/3) and nothing a shell
// would evaluate.
func ValidDeviceType(devType string) error {
	if devType == "" {
		return nil
	}
	if len(devType) > 64 || strings.Contains(devType, "..") {
		return fmt.Errorf("ssh: device type %q", devType)
	}
	for i, r := range devType {
		if i == 0 {
			if !alnumRune(r) {
				return fmt.Errorf("ssh: device type %q", devType)
			}
			continue
		}
		if !deviceTypeRune(r) {
			return fmt.Errorf("ssh: device type %q", devType)
		}
	}
	return nil
}

func alnumRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	default:
		return false
	}
}

func deviceTypeRune(r rune) bool {
	return alnumRune(r) || r == ',' || r == '.' || r == '/' || r == '_' || r == '+' || r == '-'
}

func devRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '_' || r == '.' || r == '-' || r == '/':
		return true
	default:
		return false
	}
}

// Batch joins sections into one shell command with a marker before each.
func Batch(sections []Section) (string, error) {
	if len(sections) == 0 {
		return "", fmt.Errorf("ssh: no commands")
	}
	parts := make([]string, 0, len(sections)*2)
	for _, s := range sections {
		if s.Name == "" || strings.ContainsAny(s.Name, " \t'\"") {
			return "", fmt.Errorf("ssh: section %q", s.Name)
		}
		if strings.Contains(s.Command, "'") {
			return "", fmt.Errorf("ssh: command %q", s.Command)
		}
		parts = append(parts, "echo "+Marker(s.Name), s.Command)
	}
	return strings.Join(parts, "; "), nil
}

// Split divides a batch on the section markers.
// A missing marker leaves that name out of the map.
func Split(out []byte, sections []Section) map[string][]byte {
	markers := make(map[string]string, len(sections))
	for _, s := range sections {
		markers[Marker(s.Name)] = s.Name
	}
	found := make(map[string][]byte, len(sections))
	var cur string
	var buf bytes.Buffer
	flush := func() {
		if cur == "" {
			return
		}
		body := append([]byte(nil), bytes.TrimRight(buf.Bytes(), "\n")...)
		if len(body) > 0 {
			body = append(body, '\n')
		}
		found[cur] = body
		buf.Reset()
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if name, ok := markers[string(line)]; ok {
			flush()
			cur = name
			continue
		}
		if cur == "" || dfWarningLine(line) {
			continue
		}
		if buf.Len() > 0 {
			buf.WriteByte('\n')
		}
		buf.Write(line)
	}
	flush()
	return found
}

// Marker is the line a batched poll prints before a section.
func Marker(name string) string { return "---barnacle-" + name + "---" }

// dfWarningLine reports a GNU df diagnostic. stderr is kept off the poll
// buffer, and Split also drops these lines so one that still lands in a
// section does not fail meminfo, netdev, or df.
// "df:" followed by an integer stays: that is /proc/net/dev for an
// interface named df.
func dfWarningLine(line []byte) bool {
	rest, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("df:"))
	if !ok {
		return false
	}
	fields := bytes.Fields(rest)
	if len(fields) == 0 {
		return true
	}
	_, err := strconv.ParseUint(string(fields[0]), 10, 64)
	return err != nil
}

// ForceCommand is the authorized_keys command= script for a profile.
func ForceCommand(profile string, smart bool) (string, error) {
	switch profile {
	case ProfileLinux, ProfileMacOS:
		return unixForce(profile, smart)
	case ProfileWindows:
		return windowsForce(smart)
	default:
		return "", fmt.Errorf("ssh: profile %q", profile)
	}
}

func unixForce(profile string, smart bool) (string, error) {
	cmds, err := allowedExact(profile, smart)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("case $SSH_ORIGINAL_COMMAND in ")
	for _, cmd := range cmds {
		if strings.Contains(cmd, "'") {
			return "", fmt.Errorf("ssh: command %q", cmd)
		}
		_, _ = fmt.Fprintf(&b, "'%s') %s ;; ", cmd, execOf(cmd))
	}
	if smart {
		// Both device arms apply the same checks as ValidDevice. A path
		// of [A-Za-z0-9_./-] is not enough: ".." and "//" must be denied,
		// and the device is quoted so it cannot expand into more words.
		b.WriteString(`'sudo -n /usr/sbin/smartctl -j -a -n standby '/dev/*) `)
		b.WriteString(`dev=${SSH_ORIGINAL_COMMAND#sudo -n /usr/sbin/smartctl -j -a -n standby }; `)
		b.WriteString(`case "$dev" in *' '*|*..*|*//*|*[!A-Za-z0-9_./-]*) echo denied; exit 1 ;; /dev/?*) exec sudo -n /usr/sbin/smartctl -j -a -n standby "$dev" ;; *) echo denied; exit 1 ;; esac ;; `)
		// -d <type> <dev> is the scan-open form. kind and dev are checked
		// again here: the key can present any SSH_ORIGINAL_COMMAND.
		b.WriteString(`'sudo -n /usr/sbin/smartctl -j -a -n standby -d '*) `)
		b.WriteString(`rest=${SSH_ORIGINAL_COMMAND#sudo -n /usr/sbin/smartctl -j -a -n standby -d }; `)
		b.WriteString(`kind=${rest%% *}; dev=${rest#* }; `)
		b.WriteString(`case $kind in [!A-Za-z0-9]*|""|*[!A-Za-z0-9,./_+-]*|*..*) echo denied; exit 1 ;; esac; `)
		b.WriteString(`if [ "${#kind}" -gt 64 ]; then echo denied; exit 1; fi; `)
		b.WriteString(`case "$dev" in *' '*|*..*|*//*|*[!A-Za-z0-9_./-]*) echo denied; exit 1 ;; /dev/?*) exec sudo -n /usr/sbin/smartctl -j -a -n standby -d "$kind" "$dev" ;; *) echo denied; exit 1 ;; esac ;; `)
	}
	b.WriteString("*) echo denied; exit 1 ;; esac")
	return b.String(), nil
}

func execOf(cmd string) string {
	if strings.Contains(cmd, ";") {
		return "exec sh -c '" + cmd + "'"
	}
	return "exec " + cmd
}

func allowedExact(profile string, smart bool) ([]string, error) {
	osCmd, err := OSCommand(profile)
	if err != nil {
		return nil, err
	}
	root, err := RootCommand(profile)
	if err != nil {
		return nil, err
	}
	sections, err := PollSections(profile)
	if err != nil {
		return nil, err
	}
	cmds := []string{osCmd, root}
	for _, s := range sections {
		cmds = append(cmds, s.Command)
	}
	if profile != ProfileWindows {
		batch, err := Batch(sections)
		if err != nil {
			return nil, err
		}
		cmds = append(cmds, batch)
	}
	if smart {
		cmds = append(cmds, SmartVersionCommand(profile), SmartScanCommand(profile))
	}
	return cmds, nil
}

func windowsForce(smart bool) (string, error) {
	cmds, err := allowedExact(ProfileWindows, smart)
	if err != nil {
		return "", err
	}
	// Windows OpenSSH runs command= with cmd.exe unless DefaultShell is
	// changed. The wrapper is one powershell.exe -Command argument with
	// no nested quotes, so cmd.exe does not split it. The script never
	// evaluates SSH_ORIGINAL_COMMAND: exact commands run as literals, and
	// a SMART invocation runs smartctl with arguments that already matched
	// ValidDevice and ValidDeviceType.
	var assigns, clauses strings.Builder
	for i, cmd := range cmds {
		assign, clause, err := windowsClause(i, cmd)
		if err != nil {
			return "", err
		}
		assigns.WriteString(assign)
		clauses.WriteString(clause)
	}
	var b strings.Builder
	b.WriteString(`$c=$env:SSH_ORIGINAL_COMMAND; `)
	b.WriteString(assigns.String())
	b.WriteString(`switch -CaseSensitive ($c) { `)
	b.WriteString(clauses.String())
	if smart {
		b.WriteString(windowsSmartDefault())
	} else {
		b.WriteString(`default { Write-Output denied; exit 1 } `)
	}
	b.WriteString(`}`)
	script := b.String()
	if i := strings.IndexAny(script, "\"\r\n%"); i >= 0 {
		lo := i - 30
		if lo < 0 {
			lo = 0
		}
		hi := i + 30
		if hi > len(script) {
			hi = len(script)
		}
		return "", fmt.Errorf("ssh: windows force command contains %q near %q", script[i:i+1], script[lo:hi])
	}
	return `powershell.exe -NoProfile -NonInteractive -Command "` + script + `"`, nil
}

// windowsClause builds one exact-match arm. assign defines the comparison
// value. clause runs that known command. Neither one calls iex on
// SSH_ORIGINAL_COMMAND, and neither one contains a double quote.
func windowsClause(i int, cmd string) (assign, clause string, err error) {
	n := strconv.Itoa(i)
	const pfx = `powershell.exe -NoProfile -NonInteractive -Command "`
	if strings.HasPrefix(cmd, pfx) && strings.HasSuffix(cmd, `"`) {
		inner := cmd[len(pfx) : len(cmd)-1]
		expr := psExpr(inner)
		if strings.Contains(expr, `"`) {
			return "", "", fmt.Errorf("ssh: command %q", cmd)
		}
		assign = "$i" + n + "=" + expr + "; $m" + n + "='powershell.exe -NoProfile -NonInteractive -Command '+[char]34+$i" + n + "+[char]34; "
		clause = "$m" + n + " { & powershell.exe -NoProfile -NonInteractive -Command $i" + n + "; break } "
		return assign, clause, nil
	}
	if cmd == "" || strings.Join(strings.Fields(cmd), " ") != cmd || strings.ContainsAny(cmd, "\"'`$&|;<>(){}%\r\n") {
		return "", "", fmt.Errorf("ssh: command %q", cmd)
	}
	assign = "$m" + n + "=" + psExpr(cmd) + "; "
	clause = "$m" + n + " { & " + cmd + "; break } "
	return assign, clause, nil
}

// psExpr is a PowerShell expression equal to s. It uses only single quotes
// and [char]34, so the result can sit inside cmd.exe /c "...".
func psExpr(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'':
			b.WriteString("''")
		case '"':
			b.WriteString("'+[char]34+'")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// psDeviceOK is a PowerShell expression that is true when $name is a
// device path ValidDevice would accept.
func psDeviceOK(name string) string {
	return strings.ReplaceAll(
		`(($v -cmatch '^\\\\\.[\\]PhysicalDrive[0-9]+\z') -or (($v -cmatch '^/dev/[A-Za-z0-9_./-]+\z') -and (-not $v.Contains('..')) -and (-not $v.Contains('//'))))`,
		"$v", "$"+name,
	)
}

func windowsSmartDefault() string {
	return `default { ` +
		`$p='smartctl -j -a -n standby '; ` +
		`if (-not $c.StartsWith($p)) { Write-Output denied; exit 1 }; ` +
		`$rest=$c.Substring($p.Length); ` +
		`if ($rest.StartsWith('-d ')) { ` +
		`$rest=$rest.Substring(3); ` +
		`$i=$rest.IndexOf(' '); ` +
		`if ($i -lt 1 -or $rest.LastIndexOf(' ') -ne $i) { Write-Output denied; exit 1 }; ` +
		`$t=$rest.Substring(0,$i); $d=$rest.Substring($i+1); ` +
		`if (($t -cnotmatch '^[A-Za-z0-9][A-Za-z0-9,./_+-]{0,63}\z') -or $t.Contains('..') -or (-not ` + psDeviceOK("d") + `)) { Write-Output denied; exit 1 }; ` +
		`& smartctl -j -a -n standby -d $t $d ` +
		`} elseif (-not ` + psDeviceOK("rest") + `) { Write-Output denied; exit 1 } ` +
		`else { & smartctl -j -a -n standby $rest } } `
}

// AuthorizedLine is a ready-to-paste authorized_keys line.
// public is an ssh-ed25519 line. from, when set, adds from=.
// The private key is not part of the line.
func AuthorizedLine(public, profile, from string, smart bool) (string, error) {
	pub := strings.TrimSpace(public)
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || strings.ContainsAny(pub, "\r\n\"") {
		return "", fmt.Errorf("ssh: public key")
	}
	if strings.ContainsAny(from, "\"\r\n") {
		return "", fmt.Errorf("ssh: from")
	}
	force, err := ForceCommand(profile, smart)
	if err != nil {
		return "", err
	}
	if strings.Contains(force, "\n") {
		return "", fmt.Errorf("ssh: force command")
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(force)
	opts := `command="` + escaped + `",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`
	if from != "" {
		opts = `from="` + from + `",` + opts
	}
	return opts + " " + pub + "\n", nil
}

// CommandOf returns the command= value from an authorized_keys line.
func CommandOf(line string) (string, error) {
	const key = `command="`
	i := strings.Index(line, key)
	if i < 0 {
		return "", fmt.Errorf("ssh: no command=")
	}
	rest := line[i+len(key):]
	var b strings.Builder
	for j := 0; j < len(rest); j++ {
		if rest[j] == '\\' && j+1 < len(rest) {
			b.WriteByte(rest[j+1])
			j++
			continue
		}
		if rest[j] == '"' {
			return b.String(), nil
		}
		b.WriteByte(rest[j])
	}
	return "", fmt.Errorf("ssh: command quote")
}

// cimCommand prints one labeled line per CIM value. Each Win32_Processor
// adds a cpu.load line. A null LoadPercentage is `cpu.load=` with no
// digits, and two processors are two lines. ParseCIM averages the numeric
// readings and keeps the rest of the poll. The command text is part of
// the command= restriction, so it stays stable.
func cimCommand() string {
	return `powershell.exe -NoProfile -NonInteractive -Command "Get-CimInstance -ClassName Win32_Processor | ForEach-Object { Write-Output ("cpu.load=" + $_.LoadPercentage) }; Get-CimInstance -ClassName Win32_OperatingSystem | ForEach-Object { Write-Output ("mem.total_kb=" + $_.TotalVisibleMemorySize); Write-Output ("mem.free_kb=" + $_.FreePhysicalMemory) }; Get-CimInstance -ClassName Win32_LogicalDisk | Where-Object { $_.DriveType -eq 3 } | ForEach-Object { Write-Output ("disk.id=" + $_.DeviceID + " disk.size=" + $_.Size + " disk.free=" + $_.FreeSpace) }; Get-CimInstance -ClassName Win32_PerfFormattedData_Tcpip_NetworkInterface | ForEach-Object { Write-Output ("net.id=" + $_.Name + " net.in=" + $_.BytesReceivedPersec + " net.out=" + $_.BytesSentPersec) }"`
}
