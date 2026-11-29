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

func useFakeVPPInterfaces(t *testing.T) {
	t.Helper()
	previous := vppctl
	t.Cleanup(func() { vppctl = previous })
	vppctl = func(args ...string) string {
		if strings.Join(args, " ") == "show interface" {
			return vppInterfaces("10", "1", "0")
		}
		return ""
	}
}

func TestVPPReferenceCoversVPP2610Commands(t *testing.T) {
	for _, path := range []string{"set interface state", "show hardware-interfaces", "lcp create", "show ip6 fib", "show acl-plugin acl", "wireguard peer add", "create loopback interface"} {
		if vppCommands[path] == nil {
			t.Errorf("%q is missing from the VPP 26.10 reference", path)
		}
	}
	for _, path := range []string{"show bfd", "quit", "enable ip6 interface", "show route", "test vlib"} {
		if vppCommands[path] != nil {
			t.Errorf("%q is handled by FloofOS, BIRD or a plugin FloofOS does not load", path)
		}
	}

	keywords, interfaces := usageKeywords("set interface state", "set interface state <interface> [up|down|punt|enable]")
	if strings.Join(keywords, " ") != "up down punt enable" || !interfaces {
		t.Fatalf("keywords %v, interfaces %v", keywords, interfaces)
	}
	if keywords, _ := usageKeywords("show lisp petr", "Show petr"); keywords != nil {
		t.Fatalf("descriptive help produced keywords %v", keywords)
	}
}

func TestTabCompletesVPPCommandsAndArguments(t *testing.T) {
	newTestSession(t, nil)
	useFakeVPPInterfaces(t)
	currentMode = ConfigurationMode

	assertContains(t, completionsFor(t, ConfigurationMode, "set interface st"), "set interface state")
	assertContains(t, completionsFor(t, ConfigurationMode, "show acl-plugin "), "show acl-plugin acl")
	assertContains(t, completionsFor(t, ConfigurationMode, "show hardware-int"), "show hardware-interfaces")
	assertContains(t, completionsFor(t, ConfigurationMode, "ab"), "abf")

	state := completionsFor(t, ConfigurationMode, "set interface state ")
	assertContains(t, state, "set interface state ge-1-0")
	assertContains(t, state, "set interface state up")
	assertMissing(t, state, "set interface state local0")

	after := completionsFor(t, ConfigurationMode, "set interface state ge-1-0 ")
	assertContains(t, after, "set interface state ge-1-0 down")

	assertContains(t, completionsFor(t, ConfigurationMode, "show interface ge-1-0 "), "show interface ge-1-0 verbose")
	assertContains(t, completionsFor(t, ConfigurationMode, "lcp create "), "lcp create ge-1-0")

	if got := completionsFor(t, OperationalMode, "ab"); len(got) != 0 {
		t.Fatalf("configuration commands completed in operational mode: %v", got)
	}
	assertContains(t, completionsFor(t, OperationalMode, "show hardware-int"), "show hardware-interfaces")
}

func TestVPPAbbreviationsNeverShadowFloofOS(t *testing.T) {
	newTestSession(t, nil)
	currentMode = ConfigurationMode

	for input, want := range map[string]string{
		"com":                   "commit",
		"ex":                    "exit",
		"sh hardware-int":       "show hardware-interfaces",
		"set int sta ge-1-0 up": "set interface state ge-1-0 up",
		"wire pe add wg0":       "wireguard peer add wg0",
	} {
		if got, ambiguous := expandCommand(input); got != want || len(ambiguous) > 0 {
			t.Errorf("expandCommand(%q) = %q %v, want %q", input, got, ambiguous, want)
		}
	}

	for path := range vppCommands {
		if got, _ := expandCommand(path); got != path {
			t.Errorf("VPP command %q was rewritten to %q", path, got)
		}
	}
}
