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

	"github.com/floof-os/floofos-cli/internal/config"
)

func TestVPPOutputIsErrorRecognisesRealVppctlFailures(t *testing.T) {
	failures := []string{
		"delete: unknown input `'",
		"set interface ip address: unknown interface `'",
		"set acl-plugin interface: unknown input `acl 99'",
		"show: unknown input `kogg'",
		"ip route: invalid prefix",
		"set interface state: not found",
		"classify table: parse error",
	}

	for _, output := range failures {
		if !vppOutputIsError(output) {
			t.Errorf("vppOutputIsError(%q) = false, want true", output)
		}
	}
}

func TestVPPOutputIsErrorAcceptsSuccessfulOutput(t *testing.T) {
	successes := []string{
		"",
		"GE12/0/0 (up):\n  L3 172.16.32.200/24\n",
		"Note: Replacing existing rule 'web'\n",
		"Carried over custom rule: tcp dport 8080 counter accept comment \"api\"\n",
		"              Name               Idx    State  MTU\nGE12/0/0    1    up    9000\n",
		"Time now 9187.136773, Sat, 24 Oct 2026 20:55:17 GMT\n",
		"acl-plugin: 2 acls configured\n",
	}

	for _, output := range successes {
		if vppOutputIsError(output) {
			t.Errorf("vppOutputIsError(%q) = true, want false", output)
		}
	}
}

func TestBirdOutputIsError(t *testing.T) {
	if !birdOutputIsError("9001 syntax error") {
		t.Error("birdc syntax error must be detected")
	}
	if !birdOutputIsError("8001 Route not found\n") {
		t.Error("birdc 8xxx reply must be detected")
	}
	if birdOutputIsError("0001 BIRD 2.0.12 ready.\n") {
		t.Error("birdc success reply must not be flagged")
	}
	if birdOutputIsError("1002-transit-a  BGP  master4  up  Established\n") {
		t.Error("birdc protocol listing must not be flagged")
	}
}

func TestVPPDeleteFormUsesVppSyntax(t *testing.T) {
	cases := map[string]string{
		"set interface ip address GE12/0/0 10.10.10.1/32":   "set interface ip address GE12/0/0 10.10.10.1/32 del",
		"set interface ip6 address GE12/0/0 2001:db8::1/64": "set interface ip6 address GE12/0/0 2001:db8::1/64 del",
		"set interface state GE12/0/0 up":                   "set interface state GE12/0/0 down",
		"set interface mpls GE12/0/0 enable":                "set interface mpls GE12/0/0 disable",
		"set acl-plugin interface GE12/0/0 input acl 1":     "set acl-plugin interface GE12/0/0 input acl 1 del",
		"set urpf ip4 rx strict GE12/0/0":                   "set urpf ip4 rx off GE12/0/0",
	}

	for statement, want := range cases {
		got, supported := vppDeleteForm(statement)
		if !supported {
			t.Errorf("vppDeleteForm(%q) reported no inverse", statement)
			continue
		}
		if got != want {
			t.Errorf("vppDeleteForm(%q) = %q, want %q", statement, got, want)
		}
	}
}

func TestVPPDeleteFormNeverInventsADeleteVerb(t *testing.T) {
	for _, statement := range []string{
		"set interface ip address GE12/0/0 10.10.10.1/32",
		"set interface state GE12/0/0 up",
		"set acl-plugin interface GE12/0/0 input acl 1",
	} {
		got, _ := vppDeleteForm(statement)
		if strings.HasPrefix(got, "delete ") {
			t.Errorf("vppDeleteForm(%q) produced a non-existent VPP command: %q", statement, got)
		}
	}
}

func TestVPPDeleteFormReportsUnknownSettings(t *testing.T) {
	for _, statement := range []string{
		"set logging class linux-cp rate-limit 1000 level warn syslog-level notice",
		"set interface rx-placement GE12/0/0 queue 0 worker 1",
		"set interface state GE12/0/0 down",
	} {
		if _, supported := vppDeleteForm(statement); supported {
			t.Errorf("vppDeleteForm(%q) claimed an inverse it does not have", statement)
		}
	}
}

func TestDeleteFormForRoutesFloofOSAndVPPSeparately(t *testing.T) {
	floofos, supported := deleteFormFor("set routing-options router-id 10.0.0.1")
	if !supported || floofos != "delete routing-options router-id" {
		t.Fatalf("FloofOS statement = %q supported=%v", floofos, supported)
	}

	vpp, supported := deleteFormFor("set interface ip address GE12/0/0 10.10.10.1/32")
	if !supported || vpp != "set interface ip address GE12/0/0 10.10.10.1/32 del" {
		t.Fatalf("VPP statement = %q supported=%v", vpp, supported)
	}
}

func TestOrderedStatementsSurfacesUnsupportedRemovals(t *testing.T) {
	before := []string{"set hostname TEST"}
	after := []string{
		"set hostname TEST",
		"set interface ip address GE12/0/0 10.10.10.1/32",
		"set logging class linux-cp rate-limit 1000 level warn syslog-level notice",
	}

	pending, unsupported := orderedStatements(config.Diff(after, before), before)

	joined := strings.Join(pending, "\n")
	if !strings.Contains(joined, "set interface ip address GE12/0/0 10.10.10.1/32 del") {
		t.Fatalf("the VPP address removal is missing or malformed:\n%s", joined)
	}
	if strings.Contains(joined, "delete interface ip address") {
		t.Fatalf("the invalid delete verb came back:\n%s", joined)
	}

	if len(unsupported) != 1 || !strings.Contains(unsupported[0], "set logging class") {
		t.Fatalf("unsupported removals = %+v", unsupported)
	}
}

func TestBGPSubHelpReachesCarriageReturn(t *testing.T) {
	newTestSession(t, nil)
	resetHelpCache()

	complete := []string{
		"set protocols bgp peer TRANSIT export prepend 3",
		"set protocols bgp peer TRANSIT import local-pref 200",
		"set protocols bgp peer TRANSIT session passive disable",
		"set protocols bgp peer TRANSIT session password \"secret\"",
		"set protocols bgp peer TRANSIT import limit ipv4 1000",
		"set protocols bgp peer TRANSIT import as-pref 65000 150",
		"set protocols bgp peer TRANSIT import only-receive 10.0.0.0/8",
		"set protocols bgp peer TRANSIT import only-receive 10.0.0.0/8 upto /24",
		"set protocols ospf area 0 interface ge-1-0",
	}

	for _, prefix := range complete {
		suppressPager = true
		output := captureOutput(func() { showHelp(prefix + " ?") })
		suppressPager = false

		if !strings.Contains(output, "<cr>") {
			t.Errorf("%q ? never offers <cr>:\n%s", prefix, output)
		}
	}

	stillNeedsAValue := []string{
		"set protocols bgp peer TRANSIT export prepend",
		"set protocols bgp peer TRANSIT import as-pref 65000",
		"set protocols bgp peer TRANSIT import only-receive 10.0.0.0/8 upto",
		"set protocols ospf area 0",
	}

	for _, prefix := range stillNeedsAValue {
		suppressPager = true
		output := captureOutput(func() { showHelp(prefix + " ?") })
		suppressPager = false

		if strings.Contains(output, "<cr>") {
			t.Errorf("%q ? offers <cr> while a value is still missing:\n%s", prefix, output)
		}
	}
}

func TestBGPImportHelpHasNoDuplicateOptions(t *testing.T) {
	newTestSession(t, nil)
	resetHelpCache()

	suppressPager = true
	output := captureOutput(func() { showHelp("set protocols bgp peer TRANSIT import ?") })
	suppressPager = false

	seen := map[string]int{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		seen[fields[0]]++
	}

	for option, count := range seen {
		if count > 1 {
			t.Errorf("%q appears %d times in the import help", option, count)
		}
	}

	if len(seen) < 20 {
		t.Fatalf("the import help listing looks too short:\n%s", output)
	}
}

func TestHelpColumnsAreAligned(t *testing.T) {
	previousMode := currentMode
	t.Cleanup(func() { currentMode = previousMode })
	currentMode = ConfigurationMode
	resetHelpCache()

	for _, prefix := range []string{
		"set protocols bgp", "set protocols bgp peer TRANSIT", "set protocols bgp peer TRANSIT session",
		"set protocols bgp peer TRANSIT import", "set protocols bgp peer TRANSIT capability",
		"set protocols ospf area 0 interface ge-1-0", "set routing-options",
	} {
		suppressPager = true
		output := captureOutput(func() { showHelp(prefix + " ?") })
		suppressPager = false

		for _, line := range strings.Split(output, "\n") {
			if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
				continue
			}
			trimmed := strings.TrimRight(line, " ")
			if len(trimmed) <= 42 {
				continue
			}
			if strings.TrimSpace(trimmed[40:42]) != "" {
				t.Errorf("%q ? has a misaligned description column:\n  %q", prefix, line)
			}
		}
	}
}
