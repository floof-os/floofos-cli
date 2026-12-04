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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakePathvector(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "pathvector")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestShowBGPSummaryPrintsHeaderWhenNotConfigured(t *testing.T) {
	useTestRoutingFiles(t, t.TempDir())

	fakePathvector(t, "echo 'time=\"2026-11-03T00:00:00Z\" level=fatal msg=\"ASN not defined\"'\nexit 1\n")

	output := captureOutput(showBGPSummary)

	for _, unwanted := range []string{"BGP is not configured", "Start with", "No BGP sessions are running"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("output still contains %q:\n%s", unwanted, output)
		}
	}
	for _, wanted := range []string{"BGP Summary", "Local AS:      -", "Peers:         0 configured", "Peer  AS  Neighbor  State"} {
		if !strings.Contains(output, wanted) {
			t.Errorf("output is missing %q:\n%s", wanted, output)
		}
	}
}

func TestShowBGPSummaryPrintsHeaderWithoutSessions(t *testing.T) {
	useTestRoutingFiles(t, t.TempDir())
	if err := writeRoutingStatements([]string{
		"set routing-options router-id 192.0.2.1",
		"set protocols bgp asn 65000",
	}); err != nil {
		t.Fatal(err)
	}

	fakePathvector(t, "exit 0\n")

	output := captureOutput(showBGPSummary)

	if strings.Contains(output, "No BGP sessions are running") || strings.Contains(output, "set bgp peer <name>") {
		t.Errorf("output still prints the empty-session notice:\n%s", output)
	}
	for _, wanted := range []string{"Local AS:      65000", "Router ID:     192.0.2.1", "Peer  AS  Neighbor  State"} {
		if !strings.Contains(output, wanted) {
			t.Errorf("output is missing %q:\n%s", wanted, output)
		}
	}
}

func TestRouteListingsOfADownSessionAreExplained(t *testing.T) {
	got := birdRouteProblem("advertised", "UPSTREAM1_AS142264_v4", "BIRD 2.20.1 ready.\nNo valid tables\n", errors.New("exit status 1"))
	if got != "No advertised routes for UPSTREAM1_AS142264_v4, the session is not established\n" {
		t.Fatalf("a session that is not up must be explained, got %q", got)
	}
	if got := birdRouteProblem("rejected", "X_AS1_v4", "", errors.New("exit status 1")); !strings.HasPrefix(got, "error: cannot show the rejected routes of X_AS1_v4") {
		t.Fatalf("other failures keep the error: %q", got)
	}
}

func TestMissingRPKITablesAreExplained(t *testing.T) {
	output := captureOutput(func() {
		if !rpkiTablesMissing("syntax error, unexpected CF_SYM_UNDEFINED, expecting CF_SYM_KNOWN") {
			t.Error("the BIRD syntax error about rpki4 must be recognised")
		}
	})
	if !strings.Contains(output, "there are no RPKI tables") || strings.Contains(output, "CF_SYM") {
		t.Fatalf("show route rpki without RPKI tables must explain it:\n%s", output)
	}
}

func TestShowProtocolsColumnsFitLongNames(t *testing.T) {
	bird := `Name       Proto      Table      State  Since         Info
device1    Device     ---        up     2026-12-01 17:46:22
floofos_static4 Static     master4    up     2026-12-01 17:47:50
UPSTREAM1_AS142264_v4 BGP        ---        start  2026-12-03 20:30:34  Active        Socket: No route to host
  Description:    AS142264 transit via ge-1-0
`
	want := `Name                   Proto   Table    State  Since                Info
device1                Device  ---      up     2026-12-01 17:46:22
floofos_static4        Static  master4  up     2026-12-01 17:47:50
UPSTREAM1_AS142264_v4  BGP     ---      start  2026-12-03 20:30:34  Active Socket: No route to host
  Description:    AS142264 transit via ge-1-0
`
	if got := alignProtocolTable(bird); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestBGPSessionsOfDownPeersKeepTheirColumns(t *testing.T) {
	status := `PEER             AS      NEIGHBOR      STATE  IN      OUT  SINCE                INFO
UPSTREAM1        142264  198.15.25.48  start               2026-12-03 20:30:34  Active Socket: No route to host
IX1              64500   192.0.2.9     up     812     3    2026-12-04 10:00:00  Established
rpki1            -       -             up     344457  -    2026-12-03 20:30:35  Established
`
	sessions, rpki := parsePathvectorStatus(status)
	if len(sessions) != 2 || rpki != "up (344457 ROAs)" {
		t.Fatalf("sessions %+v rpki %q", sessions, rpki)
	}
	if down := sessions[0]; down.state != "Active" || down.since != "2026-12-03 20:30:34" || down.received != 0 {
		t.Fatalf("a session without IN/OUT counts shifted its columns: %+v", down)
	}
	if up := sessions[1]; up.state != "Established" || up.received != 812 || up.advertised != 3 || up.since != "2026-12-04 10:00:00" {
		t.Fatalf("established session: %+v", up)
	}
	if table := bgpSessionTable(sessions); !strings.Contains(table, "Up/Down") || strings.Contains(table, "Socket") {
		t.Fatalf("the summary shows the BGP state, the socket error belongs to show bgp peer:\n%s", table)
	}
}
