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

func eventLines(events []event) string {
	var lines []string
	for _, item := range events {
		lines = append(lines, fmt.Sprintf("%d %s: %s", item.severity, item.tag, item.message))
	}
	return strings.Join(lines, "\n")
}

func TestLinkTrackerReportsOnlyStateChanges(t *testing.T) {
	previous := vppctl
	t.Cleanup(func() { vppctl = previous })
	vppctl = func(args ...string) string {
		if strings.Join(args, " ") == "show hardware-interfaces ge-1-0" {
			return vppHardware
		}
		return ""
	}

	tracker := linkTracker{}
	var events []event
	for _, line := range []string{
		"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN",
		"3: ge-1-0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc mq state UP",
		"4: ge-1-0.100@ge-1-0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc noqueue state UP",
		"3: ge-1-0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 9000 qdisc mq state DOWN",
		"3: ge-1-0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 9000 qdisc mq state DOWN",
		"4: ge-1-0.100@ge-1-0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 9000 qdisc noqueue state DOWN",
		"3: ge-1-0: <BROADCAST,MULTICAST> mtu 9000 qdisc mq state DOWN",
		"3: ge-1-0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc mq state UP",
		"Deleted 3: ge-1-0: <BROADCAST,MULTICAST> mtu 9000 qdisc mq state DOWN",
		"3: ge-1-0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc mq state UP",
	} {
		events = append(events, tracker.update(line)...)
	}

	want := strings.Join([]string{
		"4 LINK_DOWN: interface ge-1-0 changed state to down",
		"4 LINK_DOWN: interface ge-1-0 changed state to administratively down",
		"5 LINK_UP: interface ge-1-0 changed state to up, speed 10 Gbps",
	}, "\n")
	if got := eventLines(events); got != want {
		t.Fatalf("events\n--- got\n%s\n--- want\n%s", got, want)
	}
}

func TestJournalEventsReportFailedLoginsAndServices(t *testing.T) {
	cases := []struct {
		identifier, message, want string
	}{
		{"sshd", "Failed password for root from 203.0.113.7 port 51234 ssh2", "4 LOGIN_FAILED: user root from 203.0.113.7 port 51234 via ssh, reason wrong password"},
		{"sshd", "Failed password for invalid user admin from 198.51.100.9 port 40112 ssh2", "4 LOGIN_FAILED: user admin from 198.51.100.9 port 40112 via ssh, reason invalid user"},
		{"login", "FAILED LOGIN (1) on '/dev/ttyS0' FOR 'root', Authentication failure", "4 LOGIN_FAILED: user root on console (ttyS0), reason authentication failure"},
		{"login", "FAILED LOGIN (2) on '/dev/pts/3' from '198.51.100.20' FOR 'bob', Authentication failure", "4 LOGIN_FAILED: user bob from 198.51.100.20 via telnet (pts/3), reason authentication failure"},
		{"systemd", "bird-dataplane.service: Failed with result 'exit-code'.", "3 SERVICE_FAILED: service bird-dataplane failed (exit-code)"},
		{"sshd", "Accepted password for root from 203.0.113.7 port 51234 ssh2", ""},
		{"systemd", "session-3.scope: Failed with result 'exit-code'.", ""},
	}
	for _, entry := range cases {
		if got := eventLines(journalEvents(entry.identifier, entry.message)); got != entry.want {
			t.Errorf("%s %q: got %q, want %q", entry.identifier, entry.message, got, entry.want)
		}
	}
}

func TestBGPStateChangesUseFloofOSPeerNames(t *testing.T) {
	before := parseBGPStates(`BIRD 2.20.0 ready.
Name       Proto      Table      State  Since         Info
UPSTREAM1_AS174_v4 BGP        ---        up     2026-11-27 12:00:00  Established
IX_RS_AS6695_v6 BGP        ---        start  12:00:01  Active        Socket: Connection refused
floofos_static4 Static     master4    up     2026-11-27 11:59:58
`)
	after := parseBGPStates(`BIRD 2.20.0 ready.
Name       Proto      Table      State  Since         Info
UPSTREAM1_AS174_v4 BGP        ---        start  12:05:00  Idle          Received: Hold timer expired
IX_RS_AS6695_v6 BGP        ---        up     12:05:01  Established
`)

	details := func(protocol string) map[string]string {
		return map[string]map[string]string{
			"UPSTREAM1_AS174_v4": {"Neighbor address": "203.0.113.1", "Neighbor AS": "174", "Last error": "Hold timer expired"},
			"IX_RS_AS6695_v6":    {"Neighbor address": "2001:7f8::1a27:5051:c09", "Neighbor AS": "6695"},
		}[protocol]
	}
	names := map[string]string{"UPSTREAM1": "upstream1", "IX_RS": "ix-rs"}

	want := strings.Join([]string{
		"5 BGP_STATE_CHANGED: peer ix-rs 2001:7f8::1a27:5051:c09 (AS6695, ipv6) Active -> Established",
		"4 BGP_STATE_CHANGED: peer upstream1 203.0.113.1 (AS174, ipv4) Established -> Idle, reason: Hold timer expired",
	}, "\n")
	if got := eventLines(bgpEvents(stateChanges(before, after, "Established"), after, details, names)); got != want {
		t.Fatalf("events\n--- got\n%s\n--- want\n%s", got, want)
	}

	removed := bgpEvents(stateChanges(after, map[string]string{}, "Established"), map[string]string{}, func(string) map[string]string { return nil }, nil)
	if got := eventLines(removed); got != "4 BGP_STATE_CHANGED: peer IX_RS (AS6695, ipv6) Established -> Down, reason: peer removed from the configuration" {
		t.Fatalf("removed peer: %q", got)
	}
}

func TestOSPFAndBFDChangesAreReported(t *testing.T) {
	ospf := func(state string) map[string]string {
		output := strings.Join([]string{
			"OSPF4:",
			fmt.Sprintf("%-12s\t%3s\t%-15s\t%-5s\t%-10s %s", "Router ID", "Pri", "     State", "DTime", "Interface", "Router IP"),
			birdNeighborLine("198.15.25.2", 1, state, "PtP  ", "35.123", "ge-1-1", "10.0.12.2"),
		}, "\n")
		states := map[string]string{}
		for key, value := range ospfNeighborStates(output) {
			states["OSPF4 "+key] = value
		}
		return states
	}
	if got := eventLines(ospfEvents(stateChanges(ospf("Full"), ospf("Init"), "Full"))); got != "4 OSPF_NEIGHBOR_CHANGED: ospf neighbor 198.15.25.2 (10.0.12.2) on ge-1-1 Full -> Init" {
		t.Fatalf("ospf: %q", got)
	}
	if got := eventLines(ospfEvents(stateChanges(ospf("Full"), ospf("Full"), "Full"))); got != "" {
		t.Fatalf("unchanged ospf neighbor reported: %q", got)
	}

	bfd := func(state string) map[string]string {
		return bfdSessionStates(strings.Join([]string{
			"floofos_bfd:",
			fmt.Sprintf("%-25s %-10s %-10s %-12s  %8s %8s", "IP address", "Interface", "State", "Since", "Interval", "Timeout"),
			fmt.Sprintf("%-25s %-10s %-10s %-12s  %7s  %7s", "10.0.12.2", "ge-1-1", state, "10:00:00.123", "0.100", "0.500"),
		}, "\n"))
	}
	got := eventLines(append(bfdEvents(stateChanges(bfd("Up"), bfd("Down"), "Up")), bfdEvents(stateChanges(bfd("Down"), bfd("Up"), "Up"))...))
	want := "4 BFD_SESSION_DOWN: neighbor 10.0.12.2 on ge-1-1 Up -> Down\n5 BFD_SESSION_UP: neighbor 10.0.12.2 on ge-1-1 Down -> Up"
	if got != want {
		t.Fatalf("bfd\n--- got\n%s\n--- want\n%s", got, want)
	}
}
