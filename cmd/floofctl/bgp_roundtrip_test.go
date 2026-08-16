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
	"reflect"
	"testing"
)

func boolPtr(v bool) *bool {
	return &v
}

func fullBGPConfigFixture() *BGPConfig {
	return &BGPConfig{
		Global: BGPGlobal{
			ASN:      65001,
			RouterID: "192.0.2.1",
			Prefixes: []string{"192.0.2.0/24", "2001:db8::/32"},
			PrefixCommunities: map[string][]string{
				"192.0.2.0/24":    {"65001,100", "65001,200"},
				"198.51.100.0/24": {"65001,300"},
			},
			AuthorizedProviders: map[string][]int{
				"192.0.2.0/24": {64512, 64513},
			},
			TransitASNs: []int{174, 3356},
			RPKIEnable:  boolPtr(true),
			Kernel: &BGPKernel{
				Learn: boolPtr(true),
				Table: 100,
				Statics: map[string]string{
					"10.0.0.0/8":    "192.0.2.254",
					"172.16.0.0/12": "192.0.2.253",
				},
			},
			Optimizer: &BGPOptimizer{
				Targets:             []string{"192.0.2.10"},
				LatencyThreshold:    100,
				PacketLossThreshold: 2.5,
				ProbeUDP:            boolPtr(true),
			},
			MRT: map[string]*BGPMRT{
				"archive": {File: "/var/log/mrt/%N_%F.mrt", Interval: 300, Table: "master4"},
			},
			VRRP: map[string]any{
				"group1": map[string]any{
					"priority":  100,
					"interface": "eth0",
				},
			},
			BFD: map[string]any{
				"peer1": map[string]any{
					"interval":   200,
					"multiplier": 3,
				},
			},
		},
		Templates: map[string]*BGPPeer{
			"upstream": {
				FilterRPKI: boolPtr(true),
				LocalPref:  200,
				ASPrefs:    map[int]int{174: 150, 3356: 120},
			},
		},
		Peers: map[string]*BGPPeer{
			"transit-a": {
				Template:    "upstream",
				ASN:         64512,
				Neighbors:   []string{"192.0.2.2", "2001:db8::2"},
				Description: "Transit A",
				DontReceive: []string{"10.0.0.0/8", "172.16.0.0/12"},
				OnlyReceive: []string{"192.0.2.0/24"},
				PrefixCommunities: map[string][]string{
					"192.0.2.0/24": {"65001,100"},
				},
				CommunityPrefs: map[string]int{
					"65001,100": 200,
					"65001,200": 150,
				},
				ASPrefs: map[int]int{64512: 180},
			},
		},
	}
}

func roundTrip(t *testing.T, cfg *BGPConfig) *BGPConfig {
	t.Helper()

	bgpConfig = cfg
	yamlOut, err := generatePathvectorYAML()
	if err != nil {
		t.Fatalf("generatePathvectorYAML() failed: %v", err)
	}

	resetBGPConfig()
	if err := parsePathvectorData([]byte(yamlOut)); err != nil {
		t.Fatalf("parsePathvectorData() failed: %v\n---\n%s", err, yamlOut)
	}

	return bgpConfig
}

func TestPathvectorRoundTripPreservesGlobal(t *testing.T) {
	want := fullBGPConfigFixture()
	got := roundTrip(t, fullBGPConfigFixture())

	if !reflect.DeepEqual(got.Global.PrefixCommunities, want.Global.PrefixCommunities) {
		t.Errorf("prefix-communities lost: got %v want %v", got.Global.PrefixCommunities, want.Global.PrefixCommunities)
	}
	if !reflect.DeepEqual(got.Global.AuthorizedProviders, want.Global.AuthorizedProviders) {
		t.Errorf("authorized-providers lost: got %v want %v", got.Global.AuthorizedProviders, want.Global.AuthorizedProviders)
	}
	if !reflect.DeepEqual(got.Global.MRT, want.Global.MRT) {
		t.Errorf("mrt lost: got %+v want %+v", got.Global.MRT, want.Global.MRT)
	}
	if !reflect.DeepEqual(got.Global.VRRP, want.Global.VRRP) {
		t.Errorf("vrrp lost: got %v want %v", got.Global.VRRP, want.Global.VRRP)
	}
	if !reflect.DeepEqual(got.Global.BFD, want.Global.BFD) {
		t.Errorf("bfd lost: got %v want %v", got.Global.BFD, want.Global.BFD)
	}
	if !reflect.DeepEqual(got.Global.Kernel.Statics, want.Global.Kernel.Statics) {
		t.Errorf("kernel statics lost: got %v want %v", got.Global.Kernel.Statics, want.Global.Kernel.Statics)
	}
	if got.Global.Optimizer.PacketLossThreshold != want.Global.Optimizer.PacketLossThreshold {
		t.Errorf("packet-loss-threshold lost: got %v want %v", got.Global.Optimizer.PacketLossThreshold, want.Global.Optimizer.PacketLossThreshold)
	}
}

func TestPathvectorRoundTripPreservesPeer(t *testing.T) {
	want := fullBGPConfigFixture()
	got := roundTrip(t, fullBGPConfigFixture())

	wantPeer := want.Peers["transit-a"]
	gotPeer, ok := got.Peers["transit-a"]
	if !ok {
		t.Fatal("peer transit-a lost after round-trip")
	}

	if !reflect.DeepEqual(gotPeer.DontReceive, wantPeer.DontReceive) {
		t.Errorf("dont-receive lost: got %v want %v", gotPeer.DontReceive, wantPeer.DontReceive)
	}
	if !reflect.DeepEqual(gotPeer.OnlyReceive, wantPeer.OnlyReceive) {
		t.Errorf("only-receive lost: got %v want %v", gotPeer.OnlyReceive, wantPeer.OnlyReceive)
	}
	if !reflect.DeepEqual(gotPeer.PrefixCommunities, wantPeer.PrefixCommunities) {
		t.Errorf("peer prefix-communities lost: got %v want %v", gotPeer.PrefixCommunities, wantPeer.PrefixCommunities)
	}
	if !reflect.DeepEqual(gotPeer.CommunityPrefs, wantPeer.CommunityPrefs) {
		t.Errorf("community-prefs lost: got %v want %v", gotPeer.CommunityPrefs, wantPeer.CommunityPrefs)
	}
	if !reflect.DeepEqual(gotPeer.ASPrefs, wantPeer.ASPrefs) {
		t.Errorf("as-prefs lost: got %v want %v", gotPeer.ASPrefs, wantPeer.ASPrefs)
	}

	gotTemplate, ok := got.Templates["upstream"]
	if !ok {
		t.Fatal("template upstream lost after round-trip")
	}
	if !reflect.DeepEqual(gotTemplate.ASPrefs, want.Templates["upstream"].ASPrefs) {
		t.Errorf("template as-prefs lost: got %v want %v", gotTemplate.ASPrefs, want.Templates["upstream"].ASPrefs)
	}
}

func TestPathvectorRoundTripIsStable(t *testing.T) {
	bgpConfig = fullBGPConfigFixture()
	first, err := generatePathvectorYAML()
	if err != nil {
		t.Fatalf("generatePathvectorYAML() failed: %v", err)
	}

	resetBGPConfig()
	if err := parsePathvectorData([]byte(first)); err != nil {
		t.Fatalf("parsePathvectorData() failed: %v", err)
	}

	second, err := generatePathvectorYAML()
	if err != nil {
		t.Fatalf("generatePathvectorYAML() failed: %v", err)
	}

	if first != second {
		t.Errorf("generate is not stable across a round-trip\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
}

func TestGeneratePathvectorYAMLIsDeterministic(t *testing.T) {
	bgpConfig = fullBGPConfigFixture()

	first, err := generatePathvectorYAML()
	if err != nil {
		t.Fatalf("generatePathvectorYAML() failed: %v", err)
	}

	for i := 0; i < 20; i++ {
		next, err := generatePathvectorYAML()
		if err != nil {
			t.Fatalf("generatePathvectorYAML() failed: %v", err)
		}
		if next != first {
			t.Fatalf("map iteration order leaked into output on run %d\n--- first ---\n%s\n--- next ---\n%s", i, first, next)
		}
	}
}

func TestPreImportFilterKeepsCustomHook(t *testing.T) {
	custom := "if (bgp_path.len > 10) then reject;"

	bgpConfig = &BGPConfig{
		Global:    BGPGlobal{ASN: 65001, RouterID: "192.0.2.1"},
		Templates: make(map[string]*BGPPeer),
		Peers: map[string]*BGPPeer{
			"peer1": {
				ASN:             64512,
				Neighbors:       []string{"192.0.2.2"},
				DontReceive:     []string{"10.0.0.0/8"},
				PreImportFilter: custom,
			},
		},
	}

	got := roundTrip(t, bgpConfig)

	peer := got.Peers["peer1"]
	if peer == nil {
		t.Fatal("peer1 lost after round-trip")
	}
	if !reflect.DeepEqual(peer.DontReceive, []string{"10.0.0.0/8"}) {
		t.Errorf("dont-receive lost: got %v", peer.DontReceive)
	}
	if peer.PreImportFilter != custom {
		t.Errorf("custom pre-import-filter lost: got %q want %q", peer.PreImportFilter, custom)
	}
}

func TestParsePathvectorDataToleratesScalarTypes(t *testing.T) {
	raw := []byte("asn: \"65001\"\nrouter-id: 192.0.2.1\nrpki-enable: \"true\"\nconfederation: 65100\noptimizer:\n  packet-loss-threshold: 2\n")

	resetBGPConfig()
	if err := parsePathvectorData(raw); err != nil {
		t.Fatalf("parsePathvectorData() failed: %v", err)
	}

	if bgpConfig.Global.ASN != 65001 {
		t.Errorf("asn given as string not parsed: got %d", bgpConfig.Global.ASN)
	}
	if bgpConfig.Global.RPKIEnable == nil || !*bgpConfig.Global.RPKIEnable {
		t.Errorf("rpki-enable given as string not parsed: got %v", bgpConfig.Global.RPKIEnable)
	}
	if bgpConfig.Global.Optimizer == nil || bgpConfig.Global.Optimizer.PacketLossThreshold != 2 {
		t.Errorf("integer packet-loss-threshold not parsed into float: got %+v", bgpConfig.Global.Optimizer)
	}
}
