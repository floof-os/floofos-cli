/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package config_test

import (
	"os"
	"strings"
	"testing"

	. "github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/routing"
)

func TestMain(m *testing.M) {
	AddRules(routing.Rules())
	os.Exit(m.Run())
}

func TestTokenizeKeepsQuotedValuesTogether(t *testing.T) {
	tokens := Tokenize(`set routing-options raw-config "one two three"`)
	if len(tokens) != 4 {
		t.Fatalf("expected 4 tokens, got %d: %q", len(tokens), tokens)
	}
	if tokens[3] != `"one two three"` {
		t.Fatalf("quoted value was split: %q", tokens[3])
	}
}

func TestTokenizeKeepsEscapedQuotesInsideTheValue(t *testing.T) {
	tokens := Tokenize(`set routing-options raw-config "say \"hi there\" now \\" x`)
	want := []string{"set", "routing-options", "raw-config", `"say \"hi there\" now \\"`, "x"}
	if strings.Join(tokens, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", tokens, want)
	}
}

func TestKeyScalarDropsValue(t *testing.T) {
	cases := map[string]string{
		"set protocols bgp asn 64512":                                "set protocols bgp asn",
		"set protocols bgp peer transit-a remote-as 65000":           "set protocols bgp peer transit-a remote-as",
		"set protocols bgp peer transit-a import local-pref ipv4 90": "set protocols bgp peer transit-a import local-pref ipv4",
		"set system logging routing disable":                         "set system logging routing",
		"set service ssh port 22":                                    "set service ssh port",
		"set system login protection max-retry 5":                    "set system login protection max-retry",
		"set system login protection disable":                        "set system login protection",
		"set service ssh rate-limit 10":                              "set service ssh rate-limit",
		`set system login user bob password "$6$abc"`:                "set system login user bob password",
		`set service snmp location "DC 1 rack 4"`:                    "set service snmp location",
		"set hostname CORE-ROUTER-JKT":                               "set hostname",
	}

	for statement, want := range cases {
		if got := Key(statement); got != want {
			t.Fatalf("Key(%q) = %q, want %q", statement, got, want)
		}
	}
}

func TestKeyListKeepsWholeStatement(t *testing.T) {
	for _, statement := range []string{
		"set protocols bgp network 192.0.2.0/24",
		"set protocols bgp peer transit-a neighbor 192.0.2.1",
		"set protocols bgp peer transit-a import only-receive 10.0.0.0/8 upto /24",
		"set service ssh listen-address 10.0.0.1",
		"set acl-plugin interface xe0 input acl 1",
	} {
		if got := Key(statement); got != statement {
			t.Fatalf("Key(%q) = %q, want the whole statement", statement, got)
		}
	}
}

func TestKeyBooleanFlagIgnoresDisable(t *testing.T) {
	if Key("set routing-options kernel merge-paths enable") != Key("set routing-options kernel merge-paths disable") {
		t.Fatal("a boolean and its disabled form must share one key")
	}
	if Key("set protocols bgp peer transit-a shutdown enable") != Key("set protocols bgp peer transit-a shutdown disable") {
		t.Fatal("peer boolean and its disabled form must share one key")
	}
}

func TestDiffCountsValueChangeAsOne(t *testing.T) {
	active := []string{"set protocols bgp asn 64512", "set protocols bgp peer transit-a remote-as 65000"}
	candidate := []string{"set protocols bgp asn 64512", "set protocols bgp peer transit-a remote-as 65001"}

	changes := Diff(active, candidate)
	if len(changes) != 1 {
		t.Fatalf("expected 1 change, got %d: %+v", len(changes), changes)
	}
	if changes[0].Kind != ChangeModified {
		t.Fatalf("expected a modification, got %+v", changes[0])
	}

	rendered := Render(changes)
	want := "-  set protocols bgp peer transit-a remote-as 65000\n+  set protocols bgp peer transit-a remote-as 65001\n"
	if rendered != want {
		t.Fatalf("unexpected render:\n%s", rendered)
	}
}

func TestDiffCountsAdditionsAndRemovals(t *testing.T) {
	active := []string{"set protocols bgp asn 64512", "set interface xe0 ip address 192.0.2.1/30"}
	candidate := []string{"set protocols bgp asn 64512", "set routing-options router-id 10.0.0.1"}

	changes := Diff(active, candidate)
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %d: %+v", len(changes), changes)
	}

	rendered := Render(changes)
	if !strings.Contains(rendered, "+  set routing-options router-id 10.0.0.1") {
		t.Fatalf("missing addition:\n%s", rendered)
	}
	if !strings.Contains(rendered, "-  set interface xe0 ip address 192.0.2.1/30") {
		t.Fatalf("missing removal:\n%s", rendered)
	}
}

func TestApplyReplacesScalarAndAppendsList(t *testing.T) {
	statements := []string{"set protocols bgp asn 64512", "set protocols bgp peer transit-a neighbor 192.0.2.1"}

	statements = Apply(statements, "set protocols bgp asn 65000")
	if len(statements) != 2 {
		t.Fatalf("scalar must replace in place, got %+v", statements)
	}
	if statements[0] != "set protocols bgp asn 65000" {
		t.Fatalf("scalar was not replaced: %+v", statements)
	}

	statements = Apply(statements, "set protocols bgp peer transit-a neighbor 2001:db8::1")
	if len(statements) != 3 {
		t.Fatalf("list entry must be appended, got %+v", statements)
	}
}

func TestApplyThenRevertReturnsToZero(t *testing.T) {
	active := []string{"set protocols bgp asn 64512"}

	candidate := Apply(active, "set routing-options router-id 10.0.0.1")
	if Count(active, candidate) != 1 {
		t.Fatalf("expected 1 pending change, got %d", Count(active, candidate))
	}

	candidate = Apply(candidate, "set protocols bgp peer transit-a remote-as 65000")
	if Count(active, candidate) != 2 {
		t.Fatalf("expected 2 pending changes, got %d", Count(active, candidate))
	}

	candidate = Remove(candidate, "delete protocols bgp peer transit-a")
	if Count(active, candidate) != 1 {
		t.Fatalf("expected 1 pending change after undo, got %d", Count(active, candidate))
	}

	candidate = Remove(candidate, "delete routing-options router-id")
	if Count(active, candidate) != 0 {
		t.Fatalf("expected a clean candidate, got %d", Count(active, candidate))
	}
}

func TestRemoveDropsEverythingBelowThePrefix(t *testing.T) {
	statements := []string{
		"set protocols bgp peer transit-a remote-as 65000",
		"set protocols bgp peer transit-a neighbor 192.0.2.1",
		"set protocols bgp peer transit-b remote-as 65001",
		"create wireguard keypair name wg0",
	}

	kept := Remove(statements, "delete protocols bgp peer transit-a")
	if len(kept) != 2 {
		t.Fatalf("expected 2 statements left, got %+v", kept)
	}

	kept = Remove(kept, "delete wireguard keypair")
	if len(kept) != 1 || kept[0] != "set protocols bgp peer transit-b remote-as 65001" {
		t.Fatalf("create statement was not removed: %+v", kept)
	}
}

func TestDiffOutputIsStableAndGroupedByPrefix(t *testing.T) {
	active := []string{}
	candidate := []string{
		"set service ssh port 2222",
		"set protocols bgp asn 64512",
		"set routing-options router-id 10.0.0.1",
	}

	rendered := Render(Diff(active, candidate))
	want := "+  set protocols bgp asn 64512\n+  set routing-options router-id 10.0.0.1\n+  set service ssh port 2222\n"
	if rendered != want {
		t.Fatalf("unexpected order:\n%s", rendered)
	}
}
