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
		"sh bgp pe transit eff": "show bgp peer transit effective",
		"sh os nei":             "show ospf neighbors",
		"sh ospfv3 int":         "show ospfv3 interface",
		"sh bfd ses":            "show bfd sessions",
		"sh runn pro bgp":       "show running-config protocols bgp",
		"sh runn rou":           "show running-config routing-options",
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
	newTestSession(t, []string{
		"set protocols bgp peer transit remote-as 65001",
		"set protocols bgp peer transit neighbor 192.0.2.1",
		"set protocols bgp peer transit import local-pref 100",
	})
	resetHelpCache()
	t.Cleanup(resetHelpCache)

	cases := map[string]string{
		"se pro bgp asn 65000":                   "set protocols bgp asn 65000",
		"del pro bgp pe transit imp local-pref":  "delete protocols bgp peer transit import local-pref",
		"com":                                    "commit",
		"com ch":                                 "commit check",
		"ex":                                     "exit",
		"ro":                                     "rollback",
		"ip ro add 0.0.0.0/0 via 192.0.2.1":      "ip route add 0.0.0.0/0 via 192.0.2.1",
		"se pro bgp pe transit rem 65001":        "set protocols bgp peer transit remote-as 65001",
		"se pro bgp pe transit imp local-pr 100": "set protocols bgp peer transit import local-pref 100",
		"se rou ker le en":                       "set routing-options kernel learn enable",
		"se pro ospf ar 0 int ge-1-0 passi en":   "set protocols ospf area 0 interface ge-1-0 passive enable",
		"se pro bgp pe transit imp lim act res":  "set protocols bgp peer transit import limit action restart",
		"delete protocols bgp peer tra":          "delete protocols bgp peer tra",
		"trace add dpdk-input 10":                "trace add dpdk-input 10",
		`set protocols bgp peer transit description "sh run  x"`: `set protocols bgp peer transit description "sh run  x"`,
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
	resetHelpCache()
	t.Cleanup(resetHelpCache)

	for _, input := range []string{
		"se sys logi us bob pa s3cret",
		"se pro bgp pe sweep ses passw s3cret",
	} {
		expanded, _ := expandCommand(input)
		if !strings.Contains(expanded, " password s3cret") {
			t.Errorf("expandCommand(%q) = %q", input, expanded)
		}
		if strings.Contains(redactSecrets(expanded), "s3cret") {
			t.Errorf("%q leaks the password as %q", input, redactSecrets(expanded))
		}
	}

	if _, resolved := resolveCommand("se pro bgp pe sweep ses pas s3cret"); resolved {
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
	if _, ambiguous := expandCommand("de protocols bgp asn"); !reflect.DeepEqual(ambiguous, []string{"debug", "delete"}) {
		t.Errorf(`expandCommand("de protocols bgp asn") reported %v`, ambiguous)
	}

	if _, ambiguous := expandCommand("se rou k x"); len(ambiguous) > 0 {
		t.Errorf("an unambiguous keyword was reported: %v", ambiguous)
	}
	if _, ambiguous := expandCommand("se pro bgp peer sweep r"); !reflect.DeepEqual(ambiguous, []string{"remote-as", "role"}) {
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
	statements := []string{
		"set routing-options router-id 192.0.2.1",
		"set routing-options static route 10.0.0.0/8 next-hop 192.0.2.9",
		"set protocols bgp asn 65000",
		"set protocols bgp peer-group TRANSIT import filter rpki enable",
		"set protocols bgp peer UP1 peer-group TRANSIT",
		"set protocols bgp peer UP1 remote-as 174",
		"set protocols bgp peer UP1 neighbor 203.0.113.1",
		"set protocols bgp peer UP1 import only-receive 10.0.0.0/8 upto /24",
		"set protocols bgp peer UP1 export action-community local-as:peer-as:9 reject",
		`set protocols bgp peer UP1 description "edge uplink"`,
		"set protocols bfd interface ge-1-0 interval 300",
		"set protocols ospf area 0 interface ge-1-0 cost 10",
		"set protocols ospfv3 area 0 interface lo passive enable",
		"set system logging routing enable",
		"set service ssh port 22",
	}
	newTestSession(t, statements)
	resetHelpCache()
	t.Cleanup(resetHelpCache)

	for _, statement := range statements {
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
