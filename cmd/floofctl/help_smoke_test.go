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

func TestHelpNeverPanicsWithoutBGPState(t *testing.T) {
	previous := bgpConfig
	t.Cleanup(func() { bgpConfig = previous })

	extra := []string{
		"delete bgp",
		"delete bgp peer",
		"delete bgp peer transit-a",
		"delete bgp peer transit-a neighbor",
		"delete bgp policy upstream",
		"delete bgp system kernel",
		"set bgp peer transit-a",
		"set bgp policy upstream",
		"show bgp peer transit-a",
		"set security firewall rule web",
		"set security fail2ban jail sshd",
		"create user bob password secret",
		"delete user bob",
	}

	for _, prefix := range append(helpPrefixes(), extra...) {
		bgpConfig = nil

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

func TestValidationNeverPanicsWithoutBGPState(t *testing.T) {
	previous := bgpConfig
	t.Cleanup(func() { bgpConfig = previous })

	for _, statement := range []string{
		"set bgp peer transit-a remote-as 65000",
		"delete bgp peer transit-a",
		"delete bgp",
		"set bgp",
		"set security firewall rule web protocol tcp port 80 action accept",
		"create user bob password secret",
		"set",
		"delete",
	} {
		bgpConfig = nil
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
	previous := bgpConfig
	t.Cleanup(func() { bgpConfig = previous })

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
			bgpConfig = nil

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
		"set bgp asn 64512",
		"set bgp peer transit-a remote-as 65000",
		"set security firewall enable",
		"set security firewall rule web protocol tcp port 80 action accept",
		"set service ssh port 22",
		`create user bob password "$6$abc"`,
	}

	for _, statement := range []string{
		"delete bgp",
		"delete user",
		"delete security",
		"delete security firewall",
		"delete service",
		"delete service ssh",
		"delete bgp peer",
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
		"set bgp peer", "set bgp peer \"", "delete bgp peer \"\"",
		`create user`, `create user bob`, `create user bob password`,
		"set security firewall rule", "set security firewall rule \"\"",
		"set bgp asn notanumber", "set service ssh port -1",
		"set bgp peer a b c d e f g h",
	} {
		newTestSession(t, []string{"set bgp asn 64512"})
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
		"all", "backups", "bgp", "hostname", "resource", "running-config",
		"security", "service", "system", "traffic", "user", "users", "wireguard",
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

	for _, verb := range []string{"set", "delete", "create", "commit", "rollback", "backup", "edit"} {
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
