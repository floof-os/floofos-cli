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
	previous := bgpConfig
	t.Cleanup(func() { bgpConfig = previous })
	bgpConfig = &BGPConfig{}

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
	previous := bgpConfig
	t.Cleanup(func() { bgpConfig = previous })
	bgpConfig = &BGPConfig{}
	bgpConfig.Global.ASN = 65000
	bgpConfig.Global.RouterID = "192.0.2.1"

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
