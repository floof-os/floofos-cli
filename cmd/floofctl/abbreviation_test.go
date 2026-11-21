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
	"strings"
	"testing"
)

func TestOperationalAbbreviations(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode

	cases := map[string]string{
		"sh":                    "show",
		"sh runn":               "show running-config",
		"sh runn all":           "show running-config all",
		"sh runt":               "show runtime",
		"sh ver":                "show version",
		"sh int":                "show interface",
		"sh int addr":           "show interface addr",
		"sh ip fib":             "show ip fib",
		"sh bgp":                "show bgp",
		"sh bgp sum":            "show bgp summary",
		"sh bgp pe transit rec": "show bgp peer transit received-routes",
		"sh sys log":            "show system logging",
		"sh lcp":                "show lcp",
		"sh vlib graph":         "show vlib graph",
		"conf":                  "configure",
		"ex":                    "exit",
		"pi 192.0.2.1":          "ping 192.0.2.1",
		"tr 192.0.2.1":          "traceroute 192.0.2.1",
		"sh ?":                  "show ?",
		"sh runn ?":             "show running-config ?",
		"?":                     "?",
		"show interface ge-1-0": "show interface ge-1-0",
	}

	for input, want := range cases {
		got, ambiguous := expandCommand(input)
		if got != want || len(ambiguous) > 0 {
			t.Errorf("expandCommand(%q) = %q %v, want %q", input, got, ambiguous, want)
		}
	}
}

func TestAbbreviationNeverTurnsIntoADifferentCommand(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode

	cases := map[string]string{
		"wr":                 "wr",
		"wr mem":             "wr mem",
		"write memory":       "write memory",
		"conf t":             "configure t",
		"sh ip int br":       "show ip int br",
		"sh ip ro":           "show ip ro",
		"sh ip bgp":          "show ip bgp",
		"sh bgp neighbors":   "show bgp neighbors",
		"show configuration": "show configuration",
	}

	for input, want := range cases {
		got, ambiguous := expandCommand(input)
		if got != want || len(ambiguous) > 0 {
			t.Errorf("expandCommand(%q) = %q %v, want %q", input, got, ambiguous, want)
		}
	}
}

func TestConfigurationAbbreviations(t *testing.T) {
	newTestSession(t, nil)
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true
	newSweepConfig(t)
	bgpConfig.Peers["transit"] = &BGPPeer{ASN: 65001, Neighbors: []string{"192.0.2.1"}}
	resetHelpCache()

	cases := map[string]string{
		"se bgp asn 65000":                   "set bgp asn 65000",
		"del bgp asn":                        "delete bgp asn",
		"com":                                "commit",
		"com ch":                             "commit check",
		"ex":                                 "exit",
		"ro":                                 "rollback",
		"ip ro add 0.0.0.0/0 via 192.0.2.1":  "ip route add 0.0.0.0/0 via 192.0.2.1",
		"se bgp pe transit rem 65001":        "set bgp peer transit remote-as 65001",
		"se bgp pe transit rou local-pr 100": "set bgp peer transit route local-pref 100",
		"se bgp sys ker le":                  "set bgp system kernel learn",
		"del bgp pe transit rou local-pref":  "delete bgp peer transit route local-pref",
		"delete bgp peer tra":                "delete bgp peer tra",
		"trace add dpdk-input 10":            "trace add dpdk-input 10",
		`set bgp peer transit description "sh run  x"`: `set bgp peer transit description "sh run  x"`,
	}

	for input, want := range cases {
		got, ambiguous := expandCommand(input)
		if got != want || len(ambiguous) > 0 {
			t.Errorf("expandCommand(%q) = %q %v, want %q", input, got, ambiguous, want)
		}
	}
}

func TestAbbreviatedPasswordsAreStillRedactedInTheAuditLog(t *testing.T) {
	newTestSession(t, nil)
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true
	newSweepConfig(t)

	for _, input := range []string{
		"cr us bob pa s3cret",
		"se bgp pe sweep ses passw s3cret",
	} {
		expanded, _ := expandCommand(input)
		if !strings.Contains(expanded, " password s3cret") {
			t.Errorf("expandCommand(%q) = %q", input, expanded)
		}
		if strings.Contains(redactPassword(expanded), "s3cret") {
			t.Errorf("%q leaks the password as %q", input, redactPassword(expanded))
		}
	}

	if _, resolved := resolveCommand("se bgp pe sweep ses pas s3cret"); resolved {
		t.Error("an ambiguous keyword next to a password reached the audit log")
	}
}

func TestRootAbbreviationsReportAmbiguity(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode

	got, ambiguous := expandCommand("s")
	if got != "s" || !reflect.DeepEqual(ambiguous, []string{"show", "start", "system"}) {
		t.Errorf(`expandCommand("s") = %q %v`, got, ambiguous)
	}

	currentMode = ConfigurationMode
	if _, ambiguous := expandCommand("de bgp asn"); !reflect.DeepEqual(ambiguous, []string{"debug", "delete"}) {
		t.Errorf(`expandCommand("de bgp asn") reported %v`, ambiguous)
	}

	if _, ambiguous := expandCommand("se bgp system k x"); len(ambiguous) > 0 {
		t.Errorf("an unambiguous keyword was reported: %v", ambiguous)
	}
	if _, ambiguous := expandCommand("se bgp peer sweep ro"); !reflect.DeepEqual(ambiguous, []string{"role", "route"}) {
		t.Errorf("a FloofOS keyword should report its ambiguity, got %v", ambiguous)
	}
	if _, ambiguous := expandCommand("sh run"); !reflect.DeepEqual(ambiguous, []string{"running-config", "runtime"}) {
		t.Errorf(`expandCommand("sh run") reported %v`, ambiguous)
	}
	if _, ambiguous := expandCommand("show mem"); !reflect.DeepEqual(ambiguous, []string{"memif", "memory"}) {
		t.Errorf(`expandCommand("show mem") reported %v`, ambiguous)
	}

	if _, ambiguous := expandCommand("sh bgp"); len(ambiguous) > 0 {
		t.Errorf("show was reported as ambiguous: %v", ambiguous)
	}
}

func TestCompleteCommandsAreNeverRewritten(t *testing.T) {
	newTestSession(t, nil)
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true

	statements := sweepStatements(t)
	for _, statement := range statements {
		newSweepConfig(t)
		got, ambiguous := expandCommand(statement)
		if got != statement || len(ambiguous) > 0 {
			t.Errorf("expandCommand(%q) = %q %v", statement, got, ambiguous)
		}

		form, _ := deleteFormFor(statement)
		if got, _ := expandCommand(form); got != form {
			t.Errorf("expandCommand(%q) = %q", form, got)
		}
	}

	for prefix, children := range completionTree {
		if strings.HasPrefix(prefix, "_") {
			continue
		}
		currentMode = ConfigurationMode
		if got, _ := expandCommand(prefix); got != prefix {
			t.Errorf("tree node %q was rewritten to %q", prefix, got)
		}
		for _, child := range children {
			if strings.HasPrefix(child, "<") {
				continue
			}
			line := prefix + " " + child
			if got, _ := expandCommand(line); got != line {
				t.Errorf("tree command %q was rewritten to %q", line, got)
			}
		}
	}
}

func TestTabCompletesAnAbbreviationToTheRealCommand(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode

	cases := map[string]string{
		"conf":    "configure",
		"sh":      "show",
		"sh bg":   "show bgp",
		"sh runn": "show running-config",
	}

	for line, want := range cases {
		matches := completer(line)
		if len(matches) != 1 || strings.TrimSpace(matches[0]) != want {
			t.Errorf("completer(%q) = %v, want %q", line, matches, want)
		}
	}
}

func TestCompleterAcceptsAbbreviatedWords(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode

	matches := completer("sh ru")
	want := map[string]bool{"show running-config": true, "show runtime": true}
	if len(matches) != len(want) {
		t.Fatalf(`completer("sh ru") = %v`, matches)
	}
	for _, match := range matches {
		if !want[strings.TrimSpace(match)] {
			t.Errorf(`completer("sh ru") offered %q`, match)
		}
	}
}
