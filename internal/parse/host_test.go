// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestLinuxGolden(t *testing.T) {
	t.Run("parse: Linux /proc/net/dev golden -> interface counters", func(t *testing.T) {
		devs := mustNetDev(t, "netdev.input")
		if len(devs) != 2 {
			t.Fatalf("ifaces %d", len(devs))
		}
		byName := map[string]NetDev{}
		for _, d := range devs {
			byName[d.Name] = d
		}
		eth := byName["eth0"]
		if eth.RxBytes != 1000 || eth.RxPackets != 20 || eth.RxErrors != 1 || eth.RxDrops != 2 {
			t.Fatalf("rx %+v", eth)
		}
		if eth.TxBytes != 3000 || eth.TxPackets != 30 || eth.TxErrors != 3 || eth.TxDrops != 4 {
			t.Fatalf("tx %+v", eth)
		}
		testutil.Golden(t, filepath.Join("testdata", "netdev.golden"), formatNetDev(devs))
	})

	t.Run("parse: df -P golden -> filesystem free and used", func(t *testing.T) {
		rows := mustDF(t, "df.input")
		if len(rows) != 3 {
			t.Fatalf("rows %d", len(rows))
		}
		root := rows[0]
		if root.Mount != "/" || root.Used != 400000 || root.Available != 500000 || root.Name != "/dev/sda1" {
			t.Fatalf("root %+v", root)
		}
		if rows[2].Mount != "/mnt/my disk" || rows[2].Used != 50000 || rows[2].Available != 140000 {
			t.Fatalf("spaced %+v", rows[2])
		}
		testutil.Golden(t, filepath.Join("testdata", "df.golden"), formatDF(rows))
	})

	t.Run("loadavg golden", func(t *testing.T) {
		load := mustLoad(t, "loadavg.input")
		if load.One != 0.15 || load.Five != 0.25 || load.Fifteen != 0.5 {
			t.Fatalf("%+v", load)
		}
		testutil.Golden(t, filepath.Join("testdata", "loadavg.golden"), formatLoad(load))
	})

	t.Run("proc stat golden", func(t *testing.T) {
		cpu := mustStat(t, "proc-stat.input")
		if cpu.User != 1000 || cpu.Idle != 4000 || cpu.Steal != 5 {
			t.Fatalf("%+v", cpu)
		}
		testutil.Golden(t, filepath.Join("testdata", "proc-stat.golden"), formatStat(cpu))
	})

	t.Run("meminfo golden", func(t *testing.T) {
		mem := mustMem(t, "meminfo.input")
		if mem.TotalBytes != 16384000*1024 || mem.AvailableBytes != 9000000*1024 {
			t.Fatalf("%+v", mem)
		}
		testutil.Golden(t, filepath.Join("testdata", "meminfo.golden"), formatMem(mem))
	})
}

func TestDarwinGolden(t *testing.T) {
	t.Run("parse: macOS netstat -ib golden -> interface counters", func(t *testing.T) {
		ifaces := mustNetstat(t, "netstat.input")
		if len(ifaces) != 2 {
			t.Fatalf("ifaces %d", len(ifaces))
		}
		var en MacIface
		for _, iface := range ifaces {
			if iface.Name == "en0" {
				en = iface
			}
		}
		if en.RxBytes != 3000 || en.RxPackets != 200 || en.RxErrors != 1 || en.TxBytes != 4000 || en.TxErrors != 2 {
			t.Fatalf("%+v", en)
		}
		testutil.Golden(t, filepath.Join("testdata", "netstat.golden"), formatMac(ifaces))
	})

	t.Run("sysctl golden", func(t *testing.T) {
		sc := mustSysctl(t, "sysctl.input")
		if sc.NCPU != 8 || sc.MemBytes != 17179869184 || sc.PageBytes != 16384 || sc.Load.One != 1.25 {
			t.Fatalf("%+v", sc)
		}
		testutil.Golden(t, filepath.Join("testdata", "sysctl.golden"), formatSysctl(sc))
	})

	t.Run("vm_stat golden", func(t *testing.T) {
		st := mustVM(t, "vmstat.input")
		if st.PageBytes != 16384 || st.Free != 1000 || st.Wired != 500 || st.Compressed != 60 {
			t.Fatalf("%+v", st)
		}
		testutil.Golden(t, filepath.Join("testdata", "vmstat.golden"), formatVM(st))
	})
}

func TestWindowsGolden(t *testing.T) {
	t.Run("parse: Windows Get-CimInstance golden -> CPU, memory, and disks", func(t *testing.T) {
		cim := mustCIM(t, "cim.input")
		if cim.CPUPercent != 12 || cim.MemTotal != 16777216*1024 || cim.MemFree != 8388608*1024 {
			t.Fatalf("host %+v", cim)
		}
		if len(cim.Disks) != 2 || cim.Disks[0].ID != "C:" || cim.Disks[0].Size != 512000000000 || cim.Disks[0].Free != 256000000000 {
			t.Fatalf("disks %+v", cim.Disks)
		}
		if len(cim.Nets) != 1 || cim.Nets[0].Name != "Ethernet" || cim.Nets[0].RxPerSec != 1000 {
			t.Fatalf("nets %+v", cim.Nets)
		}
		testutil.Golden(t, filepath.Join("testdata", "cim.golden"), formatCIM(cim))
	})
}

func TestSmartGolden(t *testing.T) {
	t.Run("smart: ATA golden maps attributes 5, 187, 188, 197, 198, and 199", func(t *testing.T) {
		disk := mustSmart(t, "smart-ata.input")
		if disk.Skipped != "" || !disk.HealthPass || disk.Protocol != "ata" {
			t.Fatalf("%+v", disk)
		}
		if !disk.ReallocatedKnown || disk.Reallocated != 0 || disk.ReportedUncorrect != 1 || disk.CommandTimeout != 2 {
			t.Fatalf("ata head %+v", disk)
		}
		if disk.Pending != 3 || disk.OfflineUncorrectable != 4 || disk.UDMACRC != 5 || disk.ErrorLogCount != 6 {
			t.Fatalf("ata tail %+v", disk)
		}
		if disk.Temperature != 35 || disk.PowerOnHours != 1234 || !disk.SelfTestPass {
			t.Fatalf("ata life %+v", disk)
		}
		testutil.Golden(t, filepath.Join("testdata", "smart-ata.golden"), formatDisk(disk))
	})

	t.Run("smart: NVMe golden maps critical_warning, media_errors, num_err_log_entries, percentage_used, and available_spare", func(t *testing.T) {
		disk := mustSmart(t, "smart-nvme.input")
		if disk.Protocol != "nvme" || !disk.CriticalWarningKnown || disk.CriticalWarning != 0 {
			t.Fatalf("%+v", disk)
		}
		if disk.MediaErrors != 1 || disk.ErrLogEntries != 2 || disk.PercentageUsed != 3 {
			t.Fatalf("nvme counts %+v", disk)
		}
		if disk.AvailableSpare != 100 || disk.SpareThreshold != 10 || disk.Temperature != 40 {
			t.Fatalf("nvme spare %+v", disk)
		}
		testutil.Golden(t, filepath.Join("testdata", "smart-nvme.golden"), formatDisk(disk))
	})

	t.Run("smart: USB SAT bridge golden maps the ATA attributes", func(t *testing.T) {
		disk := mustSmart(t, "smart-usb.input")
		if disk.Protocol != "sat" || disk.Name != "/dev/sdb" || disk.Reallocated != 7 || disk.UDMACRC != 12 {
			t.Fatalf("%+v", disk)
		}
		testutil.Golden(t, filepath.Join("testdata", "smart-usb.golden"), formatDisk(disk))
	})

	t.Run("smart: standby is skipped", func(t *testing.T) {
		disk := mustSmart(t, "smart-standby.input")
		if disk.Skipped != "standby" || disk.HealthKnown {
			t.Fatalf("%+v", disk)
		}
		testutil.Golden(t, filepath.Join("testdata", "smart-standby.golden"), formatDisk(disk))
	})

	t.Run("smart version golden", func(t *testing.T) {
		_, body := readParse(t, "smart-version.input")
		major, minor, err := ParseSmartVersion(body)
		if err != nil {
			t.Fatal(err)
		}
		if major != 7 || minor != 4 {
			t.Fatalf("%d.%d", major, minor)
		}
		testutil.Golden(t, filepath.Join("testdata", "smart-version.golden"), []byte(fmt.Sprintf("major=%d minor=%d\n", major, minor)))
		major, minor, err = ParseSmartVersion([]byte("smartctl 6.6 2017-11-05 r4594\n"))
		if err != nil || major != 6 || minor != 6 {
			t.Fatalf("6.6 = %d.%d %v", major, minor, err)
		}
	})

	t.Run("smart scan golden", func(t *testing.T) {
		_, body := readParse(t, "smart-scan.input")
		devs, err := ParseSmartScan(body)
		if err != nil {
			t.Fatal(err)
		}
		if len(devs) != 1 || devs[0].Name != "/dev/sda" || devs[0].Type != "ata" {
			t.Fatalf("%+v", devs)
		}
		testutil.Golden(t, filepath.Join("testdata", "smart-scan.golden"), formatScan(devs))
	})
}

func TestLiveLinuxProc(t *testing.T) {
	if _, err := os.Stat("/proc/loadavg"); err != nil {
		t.Skip("no /proc")
	}
	for _, tc := range []struct {
		path string
		fn   func([]byte) error
	}{
		{"/proc/loadavg", func(b []byte) error { _, err := ParseLoadavg(b); return err }},
		{"/proc/stat", func(b []byte) error { _, err := ParseProcStat(b); return err }},
		{"/proc/meminfo", func(b []byte) error { _, err := ParseMemInfo(b); return err }},
		{"/proc/net/dev", func(b []byte) error { _, err := ParseProcNetDev(b); return err }},
	} {
		b, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := tc.fn(b); err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
	}
	out, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseLoadavg(out); err != nil {
		t.Fatal(err)
	}
}

func TestParsersReject(t *testing.T) {
	if _, err := ParseLoadavg([]byte("nope\n")); err == nil {
		t.Fatal("loadavg")
	}
	if _, err := ParseProcStat([]byte("cpu0 1 2 3 4\n")); err == nil {
		t.Fatal("stat")
	}
	if _, err := ParseMemInfo([]byte("MemTotal: 1 kB\n")); err == nil {
		t.Fatal("meminfo")
	}
	if _, err := ParseProcNetDev([]byte("no colon\n")); err == nil {
		t.Fatal("netdev")
	}
	if _, err := ParseDF([]byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n")); err == nil {
		t.Fatal("df")
	}
	if _, err := ParseCIM([]byte("hello\n")); err == nil {
		t.Fatal("cim")
	}
	if _, err := ParseSmartctl([]byte("not json\n")); err == nil {
		t.Fatal("smart")
	}
	if _, _, err := ParseSmartVersion([]byte("no version\n")); err == nil {
		t.Fatal("version")
	}
	if _, err := ParseLoadavg(bytesOf(maxInput + 1)); err == nil {
		t.Fatal("limit")
	}
}

func bytesOf(n int) []byte {
	return make([]byte, n)
}

func readParse(t *testing.T, name string) (string, []byte) {
	t.Helper()
	source, body, err := testutil.ReadInput(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if source == "" {
		t.Fatal("empty source")
	}
	return source, body
}

func mustLoad(t *testing.T, name string) Load {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseLoadavg(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustStat(t *testing.T, name string) CPUJiffies {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseProcStat(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustMem(t *testing.T, name string) Memory {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseMemInfo(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustNetDev(t *testing.T, name string) []NetDev {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseProcNetDev(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustDF(t *testing.T, name string) []Filesystem {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseDF(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustSysctl(t *testing.T, name string) Sysctl {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseSysctl(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustVM(t *testing.T, name string) VMStat {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseVMStat(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustNetstat(t *testing.T, name string) []MacIface {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseNetstatIB(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustCIM(t *testing.T, name string) CIM {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseCIM(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustSmart(t *testing.T, name string) Disk {
	t.Helper()
	_, body := readParse(t, name)
	v, err := ParseSmartctl(body)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func formatLoad(l Load) []byte {
	return []byte(fmt.Sprintf("load1=%s load5=%s load15=%s\n", num(l.One), num(l.Five), num(l.Fifteen)))
}

func formatStat(c CPUJiffies) []byte {
	return []byte(fmt.Sprintf("user=%d nice=%d system=%d idle=%d iowait=%d irq=%d softirq=%d steal=%d\n",
		c.User, c.Nice, c.System, c.Idle, c.IOWait, c.IRQ, c.SoftIRQ, c.Steal))
}

func formatMem(m Memory) []byte {
	return []byte(fmt.Sprintf("total_bytes=%d available_bytes=%d\n", m.TotalBytes, m.AvailableBytes))
}

func formatNetDev(devs []NetDev) []byte {
	cp := append([]NetDev(nil), devs...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	lines := make([]string, len(cp))
	for i, d := range cp {
		lines[i] = fmt.Sprintf("name=%s rx_bytes=%d rx_packets=%d rx_errors=%d rx_drops=%d tx_bytes=%d tx_packets=%d tx_errors=%d tx_drops=%d",
			d.Name, d.RxBytes, d.RxPackets, d.RxErrors, d.RxDrops, d.TxBytes, d.TxPackets, d.TxErrors, d.TxDrops)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func formatDF(rows []Filesystem) []byte {
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = fmt.Sprintf("fs=%s blocks=%d used=%d available=%d capacity=%s mount=%s",
			r.Name, r.Blocks, r.Used, r.Available, r.Capacity, r.Mount)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func formatSysctl(s Sysctl) []byte {
	return []byte(fmt.Sprintf("ncpu=%d mem_bytes=%d page_bytes=%d load1=%s load5=%s load15=%s\n",
		s.NCPU, s.MemBytes, s.PageBytes, num(s.Load.One), num(s.Load.Five), num(s.Load.Fifteen)))
}

func formatVM(s VMStat) []byte {
	return []byte(fmt.Sprintf("page_bytes=%d free=%d active=%d inactive=%d speculative=%d wired=%d compressed=%d\n",
		s.PageBytes, s.Free, s.Active, s.Inactive, s.Speculative, s.Wired, s.Compressed))
}

func formatMac(ifaces []MacIface) []byte {
	cp := append([]MacIface(nil), ifaces...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	lines := make([]string, len(cp))
	for i, d := range cp {
		lines[i] = fmt.Sprintf("name=%s rx_bytes=%d rx_packets=%d rx_errors=%d tx_bytes=%d tx_packets=%d tx_errors=%d",
			d.Name, d.RxBytes, d.RxPackets, d.RxErrors, d.TxBytes, d.TxPackets, d.TxErrors)
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func formatCIM(c CIM) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "cpu_percent=%s\n", num(c.CPUPercent))
	fmt.Fprintf(&b, "mem_total_bytes=%d mem_free_bytes=%d\n", c.MemTotal, c.MemFree)
	for _, d := range c.Disks {
		fmt.Fprintf(&b, "disk=%s size=%d free=%d\n", d.ID, d.Size, d.Free)
	}
	for _, n := range c.Nets {
		fmt.Fprintf(&b, "net=%s rx_per_s=%d tx_per_s=%d\n", n.Name, n.RxPerSec, n.TxPerSec)
	}
	return []byte(b.String())
}

func formatDisk(d Disk) []byte {
	if d.Skipped != "" {
		return []byte(fmt.Sprintf("device=%s skipped=%s\n", d.Name, d.Skipped))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "device=%s protocol=%s", d.Name, d.Protocol)
	if d.HealthKnown {
		state := "fail"
		if d.HealthPass {
			state = "pass"
		}
		fmt.Fprintf(&b, " health=%s", state)
	}
	if d.TemperatureKnown {
		fmt.Fprintf(&b, " temperature=%s", num(d.Temperature))
	}
	if d.PowerOnKnown {
		fmt.Fprintf(&b, " power_on_hours=%s", num(d.PowerOnHours))
	}
	b.WriteByte('\n')
	if d.ReallocatedKnown {
		fmt.Fprintf(&b, "id5_reallocated=%d\n", d.Reallocated)
	}
	if d.ReportedUncorrectKnown {
		fmt.Fprintf(&b, "id187_reported_uncorrect=%d\n", d.ReportedUncorrect)
	}
	if d.CommandTimeoutKnown {
		fmt.Fprintf(&b, "id188_command_timeout=%d\n", d.CommandTimeout)
	}
	if d.PendingKnown {
		fmt.Fprintf(&b, "id197_pending=%d\n", d.Pending)
	}
	if d.OfflineUncorrectableKnown {
		fmt.Fprintf(&b, "id198_offline_uncorrectable=%d\n", d.OfflineUncorrectable)
	}
	if d.UDMACRCKnown {
		fmt.Fprintf(&b, "id199_udma_crc=%d\n", d.UDMACRC)
	}
	if d.CriticalWarningKnown {
		fmt.Fprintf(&b, "critical_warning=%d\n", d.CriticalWarning)
	}
	if d.MediaErrorsKnown {
		fmt.Fprintf(&b, "media_errors=%d\n", d.MediaErrors)
	}
	if d.ErrLogEntriesKnown {
		fmt.Fprintf(&b, "num_err_log_entries=%d\n", d.ErrLogEntries)
	}
	if d.PercentageUsedKnown {
		fmt.Fprintf(&b, "percentage_used=%s\n", num(d.PercentageUsed))
	}
	if d.AvailableSpareKnown {
		fmt.Fprintf(&b, "available_spare=%s\n", num(d.AvailableSpare))
	}
	if d.SpareThresholdKnown {
		fmt.Fprintf(&b, "available_spare_threshold=%s\n", num(d.SpareThreshold))
	}
	if d.ErrorLogKnown {
		fmt.Fprintf(&b, "error_log_count=%d\n", d.ErrorLogCount)
	}
	if d.SelfTestKnown {
		state := "fail"
		if d.SelfTestPass {
			state = "pass"
		}
		fmt.Fprintf(&b, "self_test=%s\n", state)
	}
	return []byte(b.String())
}

func formatScan(devs []SmartDevice) []byte {
	lines := make([]string, len(devs))
	for i, d := range devs {
		lines[i] = fmt.Sprintf("name=%s type=%s protocol=%s", d.Name, d.Type, d.Protocol)
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}
