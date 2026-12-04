/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package system

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestGetVPPInterfacesRecognisesSpeedClassNames(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
cat <<'OUT'
              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count
et-2-1                            4      up          9000/0/0/0
ge-12-0                           1      up          9000/0/0/0
local0                            0     down          0/0/0/0
mge-3-0                           3      up          9000/0/0/0
tap4096                           5      up          9000/0/0/0
xe-1-0                            2      up          9000/0/0/0
OUT
`
	if err := os.WriteFile(filepath.Join(dir, "vppctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	got := getVPPInterfaces()
	want := []string{"et-2-1", "ge-12-0", "mge-3-0", "xe-1-0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("getVPPInterfaces() = %v, want %v", got, want)
	}
}

func TestLinuxNameMatchesVPPName(t *testing.T) {
	for _, name := range []string{"ge-1-0", "mge-1-0", "xe-1-0", "et-1-0", "et-12-3"} {
		if got := vppNameToLinuxName(name); got != name {
			t.Errorf("vppNameToLinuxName(%q) = %q, want %q", name, got, name)
		}
	}
}

func TestSpeedFromSpeedClassPrefix(t *testing.T) {
	cases := map[string]string{
		"ge-1-0":  "1G",
		"mge-1-0": "2.5G+",
		"xe-1-0":  "10G",
		"et-1-0":  "25G+",
	}
	for name, want := range cases {
		if got := extractSpeedFromName(name); got != want {
			t.Errorf("extractSpeedFromName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestSpeedToStringKeepsTheExactSpeed(t *testing.T) {
	cases := map[int]string{
		100:    "1G",
		1000:   "1G",
		2500:   "2.5G",
		5000:   "5G",
		10000:  "10G",
		25000:  "25G",
		56000:  "56G",
		100000: "100G",
		400000: "400G",
		800000: "800G",
	}
	for speed, want := range cases {
		if got := speedToString(speed); got != want {
			t.Errorf("speedToString(%d) = %q, want %q", speed, got, want)
		}
	}
}

func TestTheBuiltInLoopbackDoesNotEndTheFirstBoot(t *testing.T) {
	previous := vppcfgConfigFile
	t.Cleanup(func() { vppcfgConfigFile = previous })
	vppcfgConfigFile = filepath.Join(t.TempDir(), "vppcfg.vpp")

	for content, firstBoot := range map[string]bool{
		"": true,
		"create loopback interface instance 0\nlcp create loop0 host-if loop0\nset interface state loop0 up\n":     true,
		"create loopback interface instance 0\nlcp create ge-1-0 host-if ge-1-0\nlcp create loop0 host-if loop0\n": false,
		"lcp create xe-2-1 host-if xe-2-1\n":            false,
		"lcp create GigabitEthernet0/12/0 host-if e0\n": false,
	} {
		os.WriteFile(vppcfgConfigFile, []byte(content), 0o644)
		if got := IsFirstBoot(); got != firstBoot {
			t.Errorf("IsFirstBoot() = %v for:\n%s", got, content)
		}
	}
}
