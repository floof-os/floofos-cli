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
)

func withLiveBGPConfig(t *testing.T) {
	t.Helper()

	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() {
		bgpConfig = previous
		bgpStateFrozen = previousFrozen
	})

	resetBGPConfig()
	bgpConfig.Global.ASN = 64512
	bgpConfig.Global.RouterID = "10.255.255.1"
}

func TestRenderCandidateBGPYAMLLeavesLiveConfigAlone(t *testing.T) {
	withLiveBGPConfig(t)
	newTestSession(t, []string{"set bgp asn 64512"})

	live := bgpConfig
	stageConfigStatement("set bgp asn 65000")
	stageConfigStatement("set bgp peer transit-a remote-as 65001")

	rendered, err := renderCandidateBGPYAML()
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	if bgpConfig != live {
		t.Fatal("the live BGP config was replaced by the scratch config")
	}
	if bgpConfig.Global.ASN != 64512 {
		t.Fatalf("the live ASN was mutated: %d", bgpConfig.Global.ASN)
	}
	if bgpStateFrozen {
		t.Fatal("the state freeze must be lifted after rendering")
	}
	if !strings.Contains(rendered, "65000") {
		t.Fatalf("rendered YAML does not reflect the candidate:\n%s", rendered)
	}
}

func TestBGPStatementsFromYAMLRoundTrip(t *testing.T) {
	withLiveBGPConfig(t)
	newTestSession(t, nil)

	stageConfigStatement("set bgp asn 65000")
	stageConfigStatement("set bgp router-id 10.0.0.1")
	stageConfigStatement("set bgp peer transit-a remote-as 65001")

	rendered, err := renderCandidateBGPYAML()
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}

	statements, err := bgpStatementsFromYAML([]byte(rendered))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}

	if bgpConfig.Global.ASN != 64512 {
		t.Fatalf("parsing mutated the live config: %d", bgpConfig.Global.ASN)
	}

	joined := strings.Join(statements, "\n")
	for _, want := range []string{"set bgp asn 65000", "set bgp router-id 10.0.0.1", "set bgp peer transit-a remote-as 65001"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("round trip lost %q:\n%s", want, joined)
		}
	}
}

func TestBGPStatementsFromYAMLRejectsBrokenInput(t *testing.T) {
	withLiveBGPConfig(t)

	if _, err := bgpStatementsFromYAML([]byte("asn: [unterminated\n")); err == nil {
		t.Fatal("broken YAML must be reported as an error")
	}
	if bgpConfig.Global.ASN != 64512 {
		t.Fatalf("a failed parse must leave the live config alone: %d", bgpConfig.Global.ASN)
	}
}

func TestDroppedYAMLKeysReportsUnmodelledSettings(t *testing.T) {
	original := []byte("asn: 65000\nsome-unmodelled-key: true\npeers:\n  transit-a:\n    asn: 65001\n    mystery-option: 7\n")
	rendered := []byte("asn: 65000\npeers:\n  transit-a:\n    asn: 65001\n")

	dropped := droppedYAMLKeys(original, rendered)

	joined := strings.Join(dropped, ",")
	if !strings.Contains(joined, "some-unmodelled-key") {
		t.Fatalf("a dropped top-level key was not reported: %v", dropped)
	}
	if !strings.Contains(joined, "peers.transit-a.mystery-option") {
		t.Fatalf("a dropped peer key was not reported: %v", dropped)
	}
	if strings.Contains(joined, "asn") && !strings.Contains(joined, "peers.transit-a.asn") {
		if len(dropped) > 2 {
			t.Fatalf("keys that survived must not be reported: %v", dropped)
		}
	}
}
