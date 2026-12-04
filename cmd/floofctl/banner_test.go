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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func useTestLoginRecords(t *testing.T) {
	t.Helper()
	scratch := t.TempDir()
	previous := []string{releaseFile, lastBinary, timezoneFile, systemctlBinary}
	t.Cleanup(func() {
		releaseFile, lastBinary, timezoneFile, systemctlBinary = previous[0], previous[1], previous[2], previous[3]
	})

	releaseFile = filepath.Join(scratch, "floofos-release")
	lastBinary = filepath.Join(scratch, "last")
	timezoneFile = filepath.Join(scratch, "timezone")
	systemctlBinary = filepath.Join(scratch, "systemctl")

	script := "#!/bin/sh\ncase \"$7\" in\n" +
		"root) echo 'root     pts/0        188.33.18.236    2026-11-25T22:10:31+00:00   still logged in'\n" +
		"      echo 'root     pts/0        188.33.18.236    2026-11-25T22:08:14+00:00 - 2026-11-25T22:09:50+00:00  (00:01)' ;;\n" +
		"floofos) echo 'floofos  tty1         0.0.0.0          2026-11-25T21:00:05+00:00 - 2026-11-25T21:30:00+00:00  (00:29)' ;;\n" +
		"fresh) echo 'fresh    pts/2        10.0.0.9         2026-11-25T22:11:00+00:00   still logged in' ;;\n" +
		"esac\necho\necho 'wtmp begins 2026-11-22T18:30:43+00:00'\n"
	for path, content := range map[string]string{releaseFile: "1.0.0-rc1\n", timezoneFile: "UTC\n", lastBinary: script, systemctlBinary: "#!/bin/sh\nexit 0\n"} {
		if err := os.WriteFile(path, []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPreviousLoginSkipsTheCurrentSession(t *testing.T) {
	useTestLoginRecords(t)

	for _, entry := range []struct{ user, tty, want string }{
		{"root", "pts/0", "Wed Nov 25 22:08:14 2026 from 188.33.18.236 via ssh"},
		{"root", "pts/7", "Wed Nov 25 22:10:31 2026 from 188.33.18.236 via ssh"},
		{"floofos", "tty1", "Wed Nov 25 21:00:05 2026 on console"},
		{"fresh", "pts/2", ""},
	} {
		if got := previousLogin(entry.user, entry.tty); got != entry.want {
			t.Errorf("%s on %s: got %q, want %q", entry.user, entry.tty, got, entry.want)
		}
	}
}

func TestLoginBannerShowsReleaseAndArchitecture(t *testing.T) {
	useTestLoginRecords(t)

	banner := loginBanner("nobody")
	if banner != "FloofOS 1.0.0-rc1 ("+runtime.GOARCH+")" {
		t.Fatalf("banner = %q", banner)
	}
	if lines := strings.Split(loginBanner("floofos"), "\n"); len(lines) != 2 || lines[1] != "Last login: Wed Nov 25 21:00:05 2026 on console" {
		t.Fatalf("banner lines = %q", lines)
	}
}

func TestLoginBannerWarnsAboutFailedServices(t *testing.T) {
	useTestLoginRecords(t)
	failed := "#!/bin/sh\necho 'bird-dataplane.service loaded failed failed BIRD Internet Routing Daemon'\n" +
		"echo 'vpp.service            loaded failed failed vector packet processing engine'\n"
	if err := os.WriteFile(systemctlBinary, []byte(failed), 0755); err != nil {
		t.Fatal(err)
	}

	want := "FloofOS 1.0.0-rc1 (" + runtime.GOARCH + ")\n" +
		"WARNING: bird-dataplane.service failed during boot\n" +
		"WARNING: vpp.service failed during boot"
	if banner := loginBanner("nobody"); banner != want {
		t.Fatalf("banner =\n%s\nwant\n%s", banner, want)
	}
}

func TestShowVersionUsesTheCentralRelease(t *testing.T) {
	useTestLoginRecords(t)

	if !isFloofOSCommand("show version") || isFloofOSCommand("show version detail") {
		t.Fatal("show version must be handled by floofctl")
	}
	previousVPP, previousBIRD := vppctl, birdc
	t.Cleanup(func() { vppctl, birdc = previousVPP, previousBIRD })
	vppctl = func(args ...string) string { return "vpp v26.10-release built by root on buildkitsandbox\n" }
	birdc = func(args ...string) string { return "BIRD 2.20.1 ready.\nBIRD 2.20.1\nRouter ID is 192.0.2.1\n" }

	output := captureOutput(showVersion)
	for _, want := range []string{"\nFloofOS:           1.0.0-rc1 (" + runtime.GOARCH + ")\n", "\nDataplane:         VPP 26.10-release\n", "\nControl plane:     BIRD 2.20.1\n"} {
		if !strings.Contains(output, want) {
			t.Fatalf("show version lacks %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "Pathvector") {
		t.Fatalf("show version shows the dataplane and the control plane only:\n%s", output)
	}

	vppctl = func(args ...string) string { return "" }
	if output := captureOutput(showVersion); !strings.Contains(output, "Dataplane:         VPP (not running)") {
		t.Fatalf("a stopped VPP must be visible:\n%s", output)
	}
}

func TestShowSystemReportsStatusNotVersions(t *testing.T) {
	useTestLoginRecords(t)
	previousVPP, previousBIRD, previousWho := vppctl, birdc, whoBinary
	t.Cleanup(func() { vppctl, birdc, whoBinary = previousVPP, previousBIRD, previousWho })
	whoBinary = filepath.Join(t.TempDir(), "who")
	os.WriteFile(whoBinary, []byte("#!/bin/sh\n"), 0755)
	vppctl = func(args ...string) string {
		if args[1] == "threads" {
			return "0 vpp_main\n1 vpp_wk_0\n2 vpp_wk_1\n"
		}
		return "Name Idx State MTU\nge-1-0 1 up 9000/0/0/0\nloop0 2 down 9000/0/0/0\nlocal0 0 down 0/0/0/0\n"
	}
	birdc = func(args ...string) string {
		return "BIRD 2.20.1 ready.\nName       Proto      Table      State  Since         Info\ndevice1    Device     ---        up     2026-12-01 17:46:22\nUPSTREAM1_AS142264_v4 BGP ---  start  2026-12-03 20:30:34  Active\n"
	}

	output := captureOutput(showSystem)
	for _, want := range []string{"Current time:", "Dataplane:         VPP running, 2 workers, 1 of 2 interfaces up", "Control plane:     BIRD running, 1 of 2 protocols up", "Last commit:"} {
		if !strings.Contains(output, want) {
			t.Errorf("show system lacks %q:\n%s", want, output)
		}
	}
	for _, unwanted := range []string{"Model:", "Kernel:", "FloofOS:"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("versions belong to show version, not show system (%s):\n%s", unwanted, output)
		}
	}
}

func TestCtrlCIsNotReportedAsAnError(t *testing.T) {
	interrupted := exec.Command("sh", "-c", "kill -INT $$").Run()
	failed := exec.Command("sh", "-c", "exit 1").Run()

	if !interruptedByUser(interrupted) || interruptedByUser(failed) || interruptedByUser(nil) {
		t.Fatalf("interrupted %v, failed %v", interrupted, failed)
	}
}

func TestRunningConfigHidesVppcfgWaitLines(t *testing.T) {
	previous := vppcfgConfigFile
	t.Cleanup(func() { vppcfgConfigFile = previous })
	vppcfgConfigFile = filepath.Join(t.TempDir(), "vppcfg.vpp")
	content := "comment { vppcfg sync: 3 CLI statement(s) follow }\nlcp create ge-1-0 host-if ge-1-0\nwait 0.5\nset interface state ge-1-0 up\nwait 0.5\n"
	if err := os.WriteFile(vppcfgConfigFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	var commands []string
	for _, group := range getVPPConfigGroupedClean() {
		commands = append(commands, group...)
	}
	joined := strings.Join(commands, "\n")
	if strings.Contains(joined, "wait") || !strings.Contains(joined, "set interface state ge-1-0 up") {
		t.Fatalf("running config commands:\n%s", joined)
	}
}
