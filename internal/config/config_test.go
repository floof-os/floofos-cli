/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTokenizeKeepsQuotedValuesTogether(t *testing.T) {
	tokens := Tokenize(`set bgp raw-config "one two three"`)
	if len(tokens) != 4 {
		t.Fatalf("expected 4 tokens, got %d: %q", len(tokens), tokens)
	}
	if tokens[3] != `"one two three"` {
		t.Fatalf("quoted value was split: %q", tokens[3])
	}
}

func TestKeyScalarDropsValue(t *testing.T) {
	cases := map[string]string{
		"set bgp asn 64512":                           "set bgp asn",
		"set bgp peer transit-a remote-as 65000":      "set bgp peer transit-a remote-as",
		"set service ssh port 22":                     "set service ssh port",
		"set security fail2ban maxretry 5":            "set security fail2ban maxretry",
		"set security fail2ban enable":                "set security fail2ban",
		"set security rate-limit ssh 10":              "set security rate-limit ssh",
		`create user bob password "$6$abc"`:           "create user bob password",
		"set security firewall rule web protocol tcp": "set security firewall rule web",
		"set hostname CORE-ROUTER-JKT":                "set hostname",
	}

	for statement, want := range cases {
		if got := Key(statement); got != want {
			t.Fatalf("Key(%q) = %q, want %q", statement, got, want)
		}
	}
}

func TestKeyListKeepsWholeStatement(t *testing.T) {
	for _, statement := range []string{
		"set bgp prefixes 192.0.2.0/24",
		"set bgp peer transit-a neighbor 192.0.2.1",
		"set service ssh listen-address 10.0.0.1",
		"set acl-plugin interface xe0 input acl 1",
	} {
		if got := Key(statement); got != statement {
			t.Fatalf("Key(%q) = %q, want the whole statement", statement, got)
		}
	}
}

func TestKeyBooleanFlagIgnoresDisable(t *testing.T) {
	if Key("set bgp merge-paths") != Key("set bgp merge-paths disable") {
		t.Fatal("a boolean and its disabled form must share one key")
	}
	if Key("set bgp peer transit-a shutdown") != Key("set bgp peer transit-a shutdown disable") {
		t.Fatal("peer boolean and its disabled form must share one key")
	}
}

func TestDiffCountsValueChangeAsOne(t *testing.T) {
	active := []string{"set bgp asn 64512", "set bgp peer transit-a remote-as 65000"}
	candidate := []string{"set bgp asn 64512", "set bgp peer transit-a remote-as 65001"}

	changes := Diff(active, candidate)
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %d: %+v", len(changes), changes)
	}
	if changes[0].Kind != ChangeModified {
		t.Fatalf("expected a modification, got %+v", changes[0])
	}

	rendered := Render(changes)
	want := "-  set bgp peer transit-a remote-as 65000\n+  set bgp peer transit-a remote-as 65001\n"
	if rendered != want {
		t.Fatalf("unexpected render:\n%s", rendered)
	}
}

func TestDiffCountsAdditionsAndRemovals(t *testing.T) {
	active := []string{"set bgp asn 64512", "set interface xe0 ip address 192.0.2.1/30"}
	candidate := []string{"set bgp asn 64512", "set bgp router-id 10.0.0.1"}

	changes := Diff(active, candidate)
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %d: %+v", len(changes), changes)
	}

	rendered := Render(changes)
	if !strings.Contains(rendered, "+  set bgp router-id 10.0.0.1") {
		t.Fatalf("missing addition:\n%s", rendered)
	}
	if !strings.Contains(rendered, "-  set interface xe0 ip address 192.0.2.1/30") {
		t.Fatalf("missing removal:\n%s", rendered)
	}
}

func TestApplyReplacesScalarAndAppendsList(t *testing.T) {
	statements := []string{"set bgp asn 64512", "set bgp peer transit-a neighbor 192.0.2.1"}

	statements = Apply(statements, "set bgp asn 65000")
	if len(statements) != 2 {
		t.Fatalf("scalar must replace in place, got %+v", statements)
	}
	if statements[0] != "set bgp asn 65000" {
		t.Fatalf("scalar was not replaced: %+v", statements)
	}

	statements = Apply(statements, "set bgp peer transit-a neighbor 2001:db8::1")
	if len(statements) != 3 {
		t.Fatalf("list entry must be appended, got %+v", statements)
	}
}

func TestApplyThenRevertReturnsToZero(t *testing.T) {
	active := []string{"set bgp asn 64512"}

	candidate := Apply(active, "set bgp router-id 10.0.0.1")
	if Count(active, candidate) != 1 {
		t.Fatalf("expected 1 pending change, got %d", Count(active, candidate))
	}

	candidate = Apply(candidate, "set bgp peer transit-a remote-as 65000")
	if Count(active, candidate) != 2 {
		t.Fatalf("expected 2 pending changes, got %d", Count(active, candidate))
	}

	candidate = Remove(candidate, "delete bgp peer transit-a")
	if Count(active, candidate) != 1 {
		t.Fatalf("expected 1 pending change after undo, got %d", Count(active, candidate))
	}

	candidate = Remove(candidate, "delete bgp router-id")
	if Count(active, candidate) != 0 {
		t.Fatalf("expected a clean candidate, got %d", Count(active, candidate))
	}
}

func TestRemoveDropsEverythingBelowThePrefix(t *testing.T) {
	statements := []string{
		"set bgp peer transit-a remote-as 65000",
		"set bgp peer transit-a neighbor 192.0.2.1",
		"set bgp peer transit-b remote-as 65001",
		`create user bob password "$6$abc"`,
	}

	kept := Remove(statements, "delete bgp peer transit-a")
	if len(kept) != 2 {
		t.Fatalf("expected 2 statements left, got %+v", kept)
	}

	kept = Remove(kept, "delete user bob")
	if len(kept) != 1 || kept[0] != "set bgp peer transit-b remote-as 65001" {
		t.Fatalf("create statement was not removed: %+v", kept)
	}
}

func TestDiffOutputIsStableAndGroupedByPrefix(t *testing.T) {
	active := []string{}
	candidate := []string{
		"set service ssh port 2222",
		"set bgp asn 64512",
		"set bgp router-id 10.0.0.1",
	}

	rendered := Render(Diff(active, candidate))
	want := "+  set bgp asn 64512\n+  set bgp router-id 10.0.0.1\n+  set service ssh port 2222\n"
	if rendered != want {
		t.Fatalf("unexpected order:\n%s", rendered)
	}
}

func TestRouteDeleteRemovesMatchingRoutes(t *testing.T) {
	session := NewSession(filepath.Join(t.TempDir(), "candidate.json"))
	session.Begin([]string{
		"ip route add 10.0.0.0/8 via 192.0.2.1",
		"ip route add 10.0.0.0/8 via 192.0.2.2",
		"ip route add 0.0.0.0/0 via 192.0.2.1",
	})

	session.Stage("ip route del 10.0.0.0/8 via 192.0.2.2")
	if got := len(session.Candidate()); got != 2 {
		t.Fatalf("one next hop should have been removed, candidate = %v", session.Candidate())
	}

	session.Stage("ip route del 10.0.0.0/8")
	if got := session.Candidate(); len(got) != 1 || got[0] != "ip route add 0.0.0.0/0 via 192.0.2.1" {
		t.Fatalf("every next hop of the prefix should have been removed, candidate = %v", got)
	}
}
