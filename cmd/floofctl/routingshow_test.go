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
	"fmt"
	"strings"
	"testing"
)

func birdNeighborLine(id string, priority int, state, position, dead, iface, address string) string {
	return fmt.Sprintf("%-12s\t%3d\t%s/%s\t%6s\t%-10s %s", id, priority, state, position, dead, iface, address)
}

func TestParseOSPFNeighborsReadsBIRDColumns(t *testing.T) {
	output := strings.Join([]string{
		"BIRD 2.20.0 ready.",
		"OSPF4:",
		fmt.Sprintf("%-12s\t%3s\t%-15s\t%-5s\t%-10s %s", "Router ID", "Pri", "     State", "DTime", "Interface", "Router IP"),
		birdNeighborLine("198.15.25.2", 1, "Full", "PtP  ", "35.123", "ge-1-0.100", "10.0.0.2"),
		birdNeighborLine("10.0.0.3", 0, "2-Way", "Other", "38.500", "ge-1-1", "10.0.1.3"),
	}, "\n")

	neighbors := parseOSPFNeighbors(output)
	if len(neighbors) != 2 {
		t.Fatalf("expected 2 neighbors, got %+v", neighbors)
	}
	first := neighbors[0]
	if first.id != "198.15.25.2" || first.priority != "1" || first.state != "Full/PtP" ||
		first.dead != "35.123" || first.iface != "ge-1-0.100" || first.address != "10.0.0.2" {
		t.Fatalf("unexpected neighbor: %+v", first)
	}
	if neighbors[1].state != "2-Way/Other" {
		t.Fatalf("unexpected state: %+v", neighbors[1])
	}
}

func TestParseOSPFInterfacesReadsInterfaceBlocks(t *testing.T) {
	output := strings.Join([]string{
		"OSPF4:",
		"Interface ge-1-0.100 (10.0.0.1/30)",
		"\tType: ptp",
		"\tArea: 0.0.0.0 (0)",
		"\tState: PtP",
		"\tPriority: 1",
		"\tCost: 10",
		"\tHello timer: 10",
		"\tWait timer: 40",
		"\tDead timer: 40",
		"\tRetransmit timer: 5",
		"Interface lo (192.0.2.1/32)",
		"\tType: broadcast",
		"\tArea: 0.0.0.0 (0)",
		"\tState: Loopback (stub)",
		"\tCost: 10",
		"Virtual link vl0 to 192.0.2.7",
		"\tPeer IP: 10.0.0.9",
		"\tTransit area: 0.0.0.1 (1)",
		"\tState: PtP",
	}, "\n")

	interfaces := parseOSPFInterfaces(output)
	if len(interfaces) != 3 {
		t.Fatalf("expected 3 interfaces, got %+v", interfaces)
	}
	if got := interfaces[0]; got.name != "ge-1-0.100" || got.address != "10.0.0.1/30" || got.kind != "ptp" ||
		got.area != "0.0.0.0" || got.state != "PtP" || got.cost != "10" || got.hello != "10" || got.dead != "40" {
		t.Fatalf("unexpected interface: %+v", got)
	}
	if interfaces[1].state != "Loopback (stub)" {
		t.Fatalf("unexpected loopback state: %+v", interfaces[1])
	}
	if got := interfaces[2]; got.name != "vlink 192.0.2.7" || got.area != "0.0.0.1" || got.address != "10.0.0.9" {
		t.Fatalf("unexpected virtual link: %+v", got)
	}
}

func TestParseOSPFAreaCountsSumsInterfaces(t *testing.T) {
	output := strings.Join([]string{
		"OSPF4:",
		"RFC1583 compatibility: disabled",
		"Number of areas: 2",
		"Number of LSAs in DB:\t7",
		"\tArea: 0.0.0.0 (0) [BACKBONE]",
		"\t\tNumber of interfaces:\t2",
		"\t\tNumber of neighbors:\t1",
		"\tArea: 0.0.0.1 (1) ",
		"\t\tNumber of interfaces:\t1",
	}, "\n")

	areas, interfaces := parseOSPFAreaCounts(output)
	if areas != 2 || interfaces != 3 {
		t.Fatalf("got %d areas and %d interfaces", areas, interfaces)
	}
}

func TestParseBFDSessionsReadsBIRDColumns(t *testing.T) {
	output := strings.Join([]string{
		"floofos_bfd:",
		fmt.Sprintf("%-25s %-10s %-10s %-12s  %8s %8s", "IP address", "Interface", "State", "Since", "Interval", "Timeout"),
		fmt.Sprintf("%-25s %-10s %-10s %-12s  %7s  %7s", "10.0.0.2", "ge-1-0.100", "Up", "10:00:00.123", "0.100", "0.500"),
		fmt.Sprintf("%-25s %-10s %-10s %-12s  %7s  %7s", "2001:db8::2", "---", "Down", "2026-11-20", "1.000", "0.000"),
	}, "\n")

	sessions := parseBFDSessions(output)
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %+v", sessions)
	}
	if got := sessions[0]; got.address != "10.0.0.2" || got.iface != "ge-1-0.100" || got.state != "Up" ||
		got.since != "10:00:00.123" || got.interval != "0.100" || got.timeout != "0.500" {
		t.Fatalf("unexpected session: %+v", got)
	}
	if sessions[1].state != "Down" || sessions[1].iface != "---" {
		t.Fatalf("unexpected multihop session: %+v", sessions[1])
	}
}

func TestOSPFAndBFDHeadersPrintWithoutBIRD(t *testing.T) {
	newTestSession(t, nil)
	t.Setenv("PATH", t.TempDir())
	suppressPager = true
	defer func() { suppressPager = false }()

	ospf := captureOutput(func() { showOSPFCommand("ospf", nil) })
	for _, want := range []string{"OSPF Summary (OSPFv2)", "Router ID:     -", "Neighbors:     0 total, 0 full", "Neighbor ID", "Interface"} {
		if !strings.Contains(ospf, want) {
			t.Errorf("show ospf is missing %q:\n%s", want, ospf)
		}
	}

	bfd := captureOutput(func() { showBFDCommand([]string{"sessions"}) })
	for _, want := range []string{"BFD Summary", "Sessions:      0 total, 0 up, 0 down", "Address", "Timeout"} {
		if !strings.Contains(bfd, want) {
			t.Errorf("show bfd sessions is missing %q:\n%s", want, bfd)
		}
	}

	if output := captureOutput(func() { showOSPFCommand("ospfv3", []string{"lsadb", "bogus"}) }); !strings.Contains(output, "unknown input `bogus?'") {
		t.Errorf("a bad lsadb argument must be rejected, got %q", output)
	}
}
