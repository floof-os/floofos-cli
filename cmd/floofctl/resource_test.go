/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPPThreadsAndBuffersAreRead(t *testing.T) {
	threads := vppThreads(chassisFixture(t, "vpp-threads.txt"))
	if len(threads) != 7 || threads[0].name != "vpp_main" || threads[0].cpu != 1 || threads[6].cpu != 7 {
		t.Fatalf("VPP 26.10 colours show threads, the cores must still be read: %+v", threads)
	}
	if total, used := vppBuffers(chassisFixture(t, "vpp-buffers.txt")); total != 33598 || used != 6034 {
		t.Fatalf("buffers: %v used of %v", used, total)
	}
	if got := coreList([]int{2, 3, 4, 5, 6, 7, 0}); got != "0,2-7" {
		t.Fatalf("core list %q", got)
	}
}

func TestShowResourceSeparatesControlPlaneAndDataplane(t *testing.T) {
	scratch := t.TempDir()
	previous := []string{procStatFile, memInfoFile, loadAverageFile}
	previousVPP, previousCommand, previousSample := vppctl, commandOutput, cpuSampleTime
	t.Cleanup(func() {
		procStatFile, memInfoFile, loadAverageFile = previous[0], previous[1], previous[2]
		vppctl, commandOutput, cpuSampleTime = previousVPP, previousCommand, previousSample
	})
	procStatFile = filepath.Join(scratch, "stat")
	memInfoFile = filepath.Join(scratch, "meminfo")
	loadAverageFile = filepath.Join(scratch, "loadavg")
	cpuSampleTime = 0

	var stat strings.Builder
	stat.WriteString("cpu  1 2 3 4 5 6 7 8\n")
	for core := 0; core < 8; core++ {
		stat.WriteString("cpu" + string(rune('0'+core)) + " 100 0 100 800 0 0 0 0\n")
	}
	os.WriteFile(procStatFile, []byte(stat.String()), 0644)
	os.WriteFile(memInfoFile, []byte("MemTotal:        8174592 kB\nMemAvailable:    3355443 kB\nHugePages_Total:    2048\nHugePages_Free:     1366\nHugepagesize:       2048 kB\n"), 0644)
	os.WriteFile(loadAverageFile, []byte("6.13 6.14 6.10 3/312 1234\n"), 0644)
	commandOutput = func(name string, args ...string) string {
		return "Filesystem 1B-blocks Used Available Use% Mounted on\noverlay 4194304000 42991616 4151312384 2% /\n"
	}
	vppctl = func(args ...string) string {
		switch strings.Join(args, " ") {
		case "show threads":
			return chassisFixture(t, "vpp-threads.txt")
		case "show buffers":
			return chassisFixture(t, "vpp-buffers.txt")
		case "show memory main-heap":
			return chassisFixture(t, "vpp-heap.txt")
		}
		return "ge-1-0 1 up 9000/0/0/0\nloop0 3 up 9000/0/0/0\nlocal0 0 down 0/0/0/0\n"
	}

	output := captureOutput(showResource)
	for _, want := range []string{
		"Control plane",
		"CPU usage        0% (cores 0-1)",
		"Load average     6.13, 6.14, 6.10 (1, 5, 15 minutes)",
		"Memory           4.6 GiB used of 7.8 GiB (59%), 3.2 GiB available",
		"Root filesystem  41 MiB used of 3.9 GiB (1%)",
		"Dataplane (VPP)",
		"Main thread  core 1",
		"Workers      6 on cores 2-7, polling at 100%",
		"Main heap    715.9 MiB used of 1 GiB (70%)",
		"Buffers      6034 used of 33598 (18%)",
		"Hugepages    1.3 GiB used of 4 GiB (2 MiB pages, 33%)",
		"Interfaces   2 up of 2",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("show resource is missing %q:\n%s", want, output)
		}
	}

	vppctl = func(args ...string) string { return "" }
	if output := captureOutput(showResource); !strings.Contains(output, "VPP is not running") {
		t.Fatalf("a stopped VPP must be reported:\n%s", output)
	}
}
