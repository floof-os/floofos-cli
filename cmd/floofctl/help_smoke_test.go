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

func helpPrefixes() []string {
	var prefixes []string

	for prefix, children := range completionTree {
		if strings.HasPrefix(prefix, "_") {
			continue
		}
		prefixes = append(prefixes, prefix)
		for _, child := range children {
			if strings.HasPrefix(child, "<") {
				prefixes = append(prefixes, prefix+" sample")
				continue
			}
			prefixes = append(prefixes, prefix+" "+child)
		}
	}

	return prefixes
}

func TestHelpNeverPanicsWithoutRoutingState(t *testing.T) {
	newTestSession(t, nil)

	extra := []string{
		"delete protocols bgp",
		"delete protocols bgp peer",
		"delete protocols bgp peer transit-a",
		"delete protocols bgp peer transit-a neighbor",
		"delete protocols bgp peer-group upstream",
		"delete routing-options kernel",
		"set protocols bgp peer transit-a",
		"set protocols bgp peer-group upstream",
		"set protocols ospf area 0 interface ge-1-0",
		"show bgp peer transit-a",
		"show bgp peer transit-a effective",
		"show ospf",
		"show ospfv3 lsadb",
		"show bfd",
		"show running-config protocols",
		"set firewall control-plane term 10",
		"set firewall filter EDGE-IN term 10 protocol",
		"set system login user bob",
		"delete system login user bob ssh-key",
		"show firewall filter EDGE-IN",
	}

	for _, prefix := range append(helpPrefixes(), extra...) {
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Errorf("showHelp(%q) panicked: %v", prefix+" ?", recovered)
				}
			}()

			suppressPager = true
			captureOutput(func() { showHelp(prefix + " ?") })
			suppressPager = false
		}()
	}
}

func TestValidationNeverPanicsWithoutRoutingState(t *testing.T) {
	newTestSession(t, nil)

	for _, statement := range []string{
		"set protocols bgp peer transit-a remote-as 65000",
		"delete protocols bgp peer transit-a",
		"delete protocols bgp",
		"set protocols bgp",
		"set routing-options",
		"set firewall control-plane term 10 protocol tcp",
		"set system login user bob password secret",
		"set",
		"delete",
	} {
		resetHelpCache()

		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Errorf("validateStatement(%q) panicked: %v", statement, recovered)
				}
			}()

			captureOutput(func() { validateStatement(statement) })
		}()
	}
}

func TestHelpNeverPanicsOnMalformedInput(t *testing.T) {
	newTestSession(t, nil)

	suffixes := []string{"", " zzz", " 0", " <", " \"", " -1", " a b c d e", " 99999999999999999999"}

	for _, prefix := range helpPrefixes() {
		words := strings.Fields(prefix)

		var inputs []string
		for _, suffix := range suffixes {
			inputs = append(inputs, prefix+suffix)
		}
		for cut := 1; cut < len(words); cut++ {
			inputs = append(inputs, strings.Join(words[:cut], " "))
		}

		for _, input := range inputs {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Errorf("showHelp(%q) panicked: %v", input+" ?", recovered)
					}
				}()

				suppressPager = true
				captureOutput(func() { showHelp(input + " ?") })
				suppressPager = false
			}()
		}
	}
}

func TestStagingNeverWipesTheCandidateOnBroadDeletes(t *testing.T) {
	active := []string{
		"set protocols bgp asn 64512",
		"set protocols bgp peer transit-a remote-as 65000",
		"set firewall control-plane term 10 action accept",
		"set service ssh port 22",
		"set system login user bob class operator",
	}

	for _, statement := range []string{
		"delete system login user",
		"delete system login",
		"delete service",
		"delete service ssh",
	} {
		newTestSession(t, active)
		resetHelpCache()

		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Errorf("staging %q panicked: %v", statement, recovered)
				}
			}()

			captureOutput(func() { stageConfigStatement(statement) })
		}()

		if configSession.Count() != 0 {
			t.Errorf("%q removed %d statements from the candidate", statement, configSession.Count())
		}
	}
}

func TestStagingNeverPanicsOnMalformedStatements(t *testing.T) {
	for _, statement := range []string{
		"set", "delete", "create", "set ", "delete  ",
		"set protocols bgp peer", "set protocols bgp peer \"", "delete protocols bgp peer \"\"",
		"set system login user", "set system login user bob", "set system login user bob password",
		"set firewall filter", "set firewall filter \"\"", "set firewall control-plane term 10 source \"",
		"set protocols bgp asn notanumber", "set service ssh port -1",
		"set protocols bgp peer a b c d e f g h", "delete protocols", "set protocols ospf area",
		`set protocols bgp peer a hook pre-export "x \"`, "delete routing-options static route 300.0.0.0/8",
	} {
		newTestSession(t, []string{"set protocols bgp asn 64512"})
		resetHelpCache()

		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Errorf("staging %q panicked: %v", statement, recovered)
				}
			}()

			captureOutput(func() { stageConfigStatement(statement) })
		}()
	}
}

func TestRootHelpListsEveryFloofOSNounFromTheTree(t *testing.T) {
	nouns := []string{
		"all", "backups", "bgp", "bfd", "hostname", "ospf", "ospfv3", "protocols", "resource",
		"firewall", "routing-options", "running-config", "service", "system", "traffic",
		"users", "wireguard",
	}

	previousMode := currentMode
	t.Cleanup(func() { currentMode = previousMode })
	currentMode = ConfigurationMode

	for _, verb := range []string{"set", "show", "delete", "create"} {
		children, found := completionTree[verb]
		if !found {
			continue
		}

		suppressPager = true
		output := captureOutput(func() { showHelp(verb + " ?") })
		suppressPager = false

		for _, noun := range nouns {
			inTree := false
			for _, child := range children {
				if child == noun {
					inTree = true
					break
				}
			}
			if !inTree {
				continue
			}

			if !strings.Contains(output, noun) {
				t.Errorf("%q is in completionTree[%q] but %q ? never mentions it", noun, verb, verb)
			}
		}
	}
}

func TestOperationalModeHidesConfigurationGrammar(t *testing.T) {
	previous := currentMode
	t.Cleanup(func() { currentMode = previous })
	currentMode = OperationalMode

	for _, verb := range []string{"set", "delete", "create", "commit", "rollback", "backup"} {
		suppressPager = true
		output := captureOutput(func() { showHelp(verb + " ?") })
		suppressPager = false

		if !strings.Contains(output, "configuration mode only") {
			t.Errorf("%q ? in operational mode leaked help:\n%s", verb, output)
		}

		if completions := completer(verb + " "); completions != nil {
			t.Errorf("%q completion in operational mode leaked %d entries", verb, len(completions))
		}
	}
}

func TestOperationalModeStillCompletesItsOwnCommands(t *testing.T) {
	previous := currentMode
	t.Cleanup(func() { currentMode = previous })
	currentMode = OperationalMode

	if completer("sh") == nil {
		t.Fatal("a partial operational verb must still complete")
	}

	if completer("show ") == nil {
		t.Fatal("show must still complete in operational mode")
	}

	suppressPager = true
	output := captureOutput(func() { showHelp("show ?") })
	suppressPager = false

	if strings.Contains(output, "configuration mode only") {
		t.Fatalf("show help was wrongly blocked:\n%s", output)
	}
	if !strings.Contains(output, "running-config") {
		t.Fatalf("show help looks empty:\n%s", output)
	}
	if strings.Contains(output, "  configuration ") {
		t.Fatalf("show help still offers the old name:\n%s", output)
	}
}

func TestUnknownVerbInOperationalModeIsNotBlamedOnTheMode(t *testing.T) {
	previous := currentMode
	t.Cleanup(func() { currentMode = previous })
	currentMode = OperationalMode

	suppressPager = true
	output := captureOutput(func() { showHelp("zzz ?") })
	suppressPager = false

	if strings.Contains(output, "configuration mode only") {
		t.Fatalf("a typo must not be reported as a mode problem:\n%s", output)
	}
}
