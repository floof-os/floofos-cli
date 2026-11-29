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
	"time"
)

func vppInterfaces(rxBytes, rxPackets, drops string) string {
	return `              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count
ge-1-0                            1      up          9000/0/0/0     rx packets                 ` + rxPackets + `
                                                                    rx bytes                ` + rxBytes + `
                                                                    tx packets                  4526
                                                                    tx bytes                  953213
                                                                    drops                      ` + drops + `
                                                                    punt                           3
                                                                    rx-miss                        7
local0                            0     down          0/0/0/0
tap4096                           2      up          9000/0/0/0     rx packets                  4144
`
}

const vppHardware = `              Name                Idx   Link  Hardware
ge-1-0                             1     up   ge-1-0
  Link speed: 10 Gbps
  RX Queues:
    queue thread         mode
    0     vpp_wk_0 (1)   polling
  Ethernet address bc:24:11:36:6d:e5
  Intel 82599
    carrier up full duplex max-frame-size 9022

    extended stats:
      rx_good_packets                                  93736
      rx_crc_errors                                        4
      mac_local_errors                                     1
`

func TestVPPCountersAndHardwareAreParsed(t *testing.T) {
	interfaces := parseInterfaceCounters(vppInterfaces("10655664", "93758", "58597"))
	ge := interfaces["ge-1-0"]
	if ge == nil || !ge.enabled || ge.mtu != "9000" || ge.counters["rx bytes"] != 10655664 || ge.counters["rx-miss"] != 7 || ge.counters["drops"] != 58597 {
		t.Fatalf("ge-1-0 = %+v", ge)
	}
	if local := interfaces["local0"]; local == nil || local.enabled || len(local.counters) != 0 {
		t.Fatalf("local0 = %+v", local)
	}

	hardware := parseHardware(vppHardware)["ge-1-0"]
	if hardware == nil || hardware.link != "up" || hardware.speed != "10 Gbps" || hardware.mac != "bc:24:11:36:6d:e5" {
		t.Fatalf("hardware = %+v", hardware)
	}
	if crc, found := crcErrors(hardware); !found || crc != 4 {
		t.Fatalf("crc = %d %v", crc, found)
	}
}

func TestTrafficDetailShowsRatesErrorsAndDeltas(t *testing.T) {
	start := time.Now()
	baseline := trafficSample{at: start, interfaces: parseInterfaceCounters(vppInterfaces("10000000", "90000", "58590"))}
	previous := trafficSample{at: start.Add(9 * time.Second), interfaces: parseInterfaceCounters(vppInterfaces("10500000", "93000", "58595"))}
	current := trafficSample{at: start.Add(10 * time.Second), interfaces: parseInterfaceCounters(vppInterfaces("10625000", "93758", "58597"))}
	hardware := parseHardware(vppHardware)["ge-1-0"]

	want := strings.Join([]string{
		"Interface: ge-1-0, Enabled, Link is Up",
		"Speed: 10 Gbps, MTU: 9000, MAC: bc:24:11:36:6d:e5",
		"Traffic statistics:                   Total             Rate",
		"  Input bytes:                     10625000        1.00 Mbps",
		"  Output bytes:                      953213            0 bps",
		"  Input packets:                      93758          758 pps",
		"  Output packets:                      4526            0 pps",
		"Error statistics:                     Total            Delta",
		"  Input errors:                           0              [0]",
		"  Input drops:                        58597              [7]",
		"  Input missed:                           7              [0]",
		"  Input no-buffer:                        0              [0]",
		"  Output errors:                          0              [0]",
		"  Punt to control plane:                  3              [0]",
		"  CRC errors:                             4              [0]",
	}, "\n")
	if got := strings.Join(trafficDetail("ge-1-0", current, previous, baseline, hardware, hardware), "\n"); got != want {
		t.Fatalf("detail\n--- got\n%s\n--- want\n%s", got, want)
	}

	noCRC := parseHardware(strings.Replace(vppHardware, "      rx_crc_errors                                        4\n", "", 1))["ge-1-0"]
	lines := trafficDetail("ge-1-0", current, previous, baseline, noCRC, noCRC)
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, "not reported by this NIC") {
		t.Fatalf("last line without crc counters: %q", last)
	}
}

func TestTrafficOverviewListsEveryInterface(t *testing.T) {
	start := time.Now()
	previous := trafficSample{at: start, interfaces: parseInterfaceCounters(vppInterfaces("10500000", "93000", "58595"))}
	current := trafficSample{at: start.Add(time.Second), interfaces: parseInterfaceCounters(vppInterfaces("10625000", "93758", "58597"))}
	hardware := parseHardware(vppHardware)

	want := strings.Join([]string{
		"Interface  Link  Input bps  Input pps  Output bps  Output pps  Errors  Drops",
		"ge-1-0     up    1.00 Mbps  758        0 bps       0           0       2",
	}, "\n")
	if got := strings.Join(trafficOverview([]string{"ge-1-0", "gone"}, current, previous, previous, hardware), "\n"); got != want {
		t.Fatalf("overview\n--- got\n%s\n--- want\n%s", got, want)
	}
}
