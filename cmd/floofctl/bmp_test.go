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
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/routing"
)

const birdBMPOutput = `BIRD 2.20.0 ready.
Name       Proto      Table      State  Since         Info
floofos_bmp_akvorado BMP        ---        up     2026-11-27 12:00:00  Established
  Station address:   198.15.25.5
  Station port:      10179
  Pending TX:                0 B (limit 1024 MB)
  Session TX:             12.4 MB
  Total TX:               58.1 MB

floofos_bmp_collector BMP        ---        start  12:00:01  Connect       Error: Connection refused
  Station address:   2a01:4f8:10a:3c21::2
  Station port:      45678
  Last error:        Connection refused
  Pending TX:                0 B (limit 1024 MB)
  Session TX:                0 B
  Total TX:                  0 B

`

func bmpTestStations(t *testing.T) []*routing.BMPStation {
	t.Helper()
	built, errors := routing.Build(strings.Split(strings.TrimSpace(`
set routing-options bmp station akvorado address 198.15.25.5
set routing-options bmp station akvorado port 10179
set routing-options bmp station collector address 2a01:4f8:10a:3c21::2
set routing-options bmp station collector port 45678
set routing-options bmp station collector local-address 2001:db8::1
set routing-options bmp station collector monitoring pre-policy
set routing-options bmp station collector monitoring post-policy
set routing-options bmp station nms address 192.0.2.50
set routing-options bmp station nms port 5000`), "\n"), "R1")
	if len(errors) > 0 {
		t.Fatalf("build: %v", errors)
	}
	return built.BMPStations()
}

func TestBMPTableShowsEveryStation(t *testing.T) {
	sessions := parseBMPProtocols(birdBMPOutput)
	want := `Station    Address               Port   State        Since                Session TX  Total TX
akvorado   198.15.25.5           10179  Established  2026-11-27 12:00:00  12.4 MB     58.1 MB
collector  2a01:4f8:10a:3c21::2  45678  Connect      12:00:01             0 B         0 B
nms        192.0.2.50            5000   Not running  -                    -           -
`
	if got := bmpTable(bmpTestStations(t), sessions); got != want {
		t.Fatalf("table\n--- got\n%s--- want\n%s", got, want)
	}
}

func TestBMPDetailShowsTheStationAndItsLastError(t *testing.T) {
	stations := bmpTestStations(t)
	sessions := parseBMPProtocols(birdBMPOutput)
	want := `Station: collector
  State:          Connect, since 12:00:01
  Address:        2a01:4f8:10a:3c21::2 port 45678
  Local address:  2001:db8::1
  Monitoring:     pre-policy, post-policy
  Pending TX:     0 B (limit 1024 MB)
  Session TX:     0 B
  Total TX:       0 B
  Last error:     Connection refused
`
	if got := bmpDetail(stations[1], sessions["collector"]); got != want {
		t.Fatalf("detail\n--- got\n%s--- want\n%s", got, want)
	}
	if got := bmpSummary(stations, sessions); got != "akvorado Established, collector Connect, nms Not running" {
		t.Fatalf("summary = %q", got)
	}
}
