/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package security

import (
	"strings"
	"testing"
)

const sampleRuleset = `table inet floofos {
	set blacklist4 {
		type ipv4_addr
		flags timeout
	}

	chain neighbor {
		meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } counter packets 41 bytes 3280 accept comment "system-ndp"
	}

	chain system {
		tcp dport 22 ct state new limit rate 5/minute counter packets 7 bytes 420 accept comment "system-ssh"
		udp dport 3784-3785 counter packets 0 bytes 0 accept comment "system-bfd"
	}

	chain custom {
		ip saddr 10.0.0.0/8 tcp dport 8080 counter packets 3 bytes 180 accept comment "mgmt-api"
		tcp dport 23 counter packets 0 bytes 0 drop comment "no-telnet"
	}

	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state invalid counter packets 1 bytes 40 drop
		counter packets 12 bytes 960 log prefix "floofos-drop: " level info drop
	}
}`

func TestParseFirewallRulesOnlySystemAndCustom(t *testing.T) {
	rules := parseFirewallRules(sampleRuleset)

	if len(rules) != 4 {
		t.Fatalf("expected 4 rules, got %d: %+v", len(rules), rules)
	}

	byName := map[string]FirewallRule{}
	for _, rule := range rules {
		byName[rule.Name] = rule
	}

	if _, found := byName["system-ndp"]; found {
		t.Fatal("neighbor chain rules must not be listed")
	}

	ssh := byName["system-ssh"]
	if ssh.Chain != "system" || ssh.Protocol != "tcp" || ssh.Port != "22" || ssh.Action != "accept" {
		t.Fatalf("unexpected system-ssh rule: %+v", ssh)
	}

	bfd := byName["system-bfd"]
	if bfd.Protocol != "udp" || bfd.Port != "3784-3785" {
		t.Fatalf("unexpected system-bfd rule: %+v", bfd)
	}

	api := byName["mgmt-api"]
	if api.Chain != "custom" || api.SrcAddress != "10.0.0.0/8" || api.Port != "8080" {
		t.Fatalf("unexpected mgmt-api rule: %+v", api)
	}

	telnet := byName["no-telnet"]
	if telnet.Action != "drop" {
		t.Fatalf("unexpected no-telnet rule: %+v", telnet)
	}
}

func TestParseFirewallCounters(t *testing.T) {
	counters := parseFirewallCounters(sampleRuleset)

	byName := map[string]FirewallCounter{}
	for _, counter := range counters {
		byName[counter.Name] = counter
	}

	ndp := byName["system-ndp"]
	if ndp.Chain != "neighbor" || ndp.Packets != 41 || ndp.Bytes != 3280 {
		t.Fatalf("unexpected system-ndp counter: %+v", ndp)
	}

	drop := byName["default-drop"]
	if drop.Chain != "input" || drop.Packets != 12 || drop.Bytes != 960 {
		t.Fatalf("unexpected default-drop counter: %+v", drop)
	}

	invalid := byName["invalid-state"]
	if invalid.Packets != 1 {
		t.Fatalf("unexpected invalid-state counter: %+v", invalid)
	}
}

func TestPortRangeContains(t *testing.T) {
	cases := []struct {
		spec   string
		target int
		want   bool
	}{
		{"22", 22, true},
		{"22", 2222, false},
		{"1-1024", 22, true},
		{"1024-2048", 22, false},
		{"80,443,22", 22, true},
		{"80,443", 22, false},
		{"any", 22, true},
		{"", 22, true},
	}

	for _, testCase := range cases {
		if got := portRangeContains(testCase.spec, testCase.target); got != testCase.want {
			t.Fatalf("portRangeContains(%q, %d) = %v, want %v", testCase.spec, testCase.target, got, testCase.want)
		}
	}
}

func TestRuleBlocksManagement(t *testing.T) {
	if !RuleBlocksManagement("tcp", "22", "", "drop") {
		t.Fatal("dropping tcp/22 from any source must be detected as lockout")
	}
	if !RuleBlocksManagement("tcp", "1-1024", "0.0.0.0/0", "drop") {
		t.Fatal("dropping a range covering ssh must be detected as lockout")
	}
	if RuleBlocksManagement("tcp", "22", "192.0.2.1/32", "drop") {
		t.Fatal("a scoped source must not be treated as lockout")
	}
	if RuleBlocksManagement("tcp", "22", "", "accept") {
		t.Fatal("accept must never be treated as lockout")
	}
	if RuleBlocksManagement("udp", "22", "", "drop") {
		t.Fatal("udp must not be treated as lockout")
	}
}

func TestBaseRulesetLayout(t *testing.T) {
	ruleset := baseRuleset()

	if !strings.HasPrefix(ruleset, "#!/usr/sbin/nft -f\n\ntable inet floofos\ndelete table inet floofos\n") {
		t.Fatal("ruleset must start with an idempotent table reset")
	}

	for _, chain := range []string{"neighbor", "system", "custom"} {
		declared := strings.Index(ruleset, "chain "+chain+" {")
		used := strings.Index(ruleset, "jump "+chain)
		if declared == -1 || used == -1 {
			t.Fatalf("chain %s is not declared and used", chain)
		}
		if declared > used {
			t.Fatalf("chain %s is jumped to before it is declared", chain)
		}
	}

	for _, needle := range []string{
		"set blacklist4",
		"set blacklist6",
		"nd-neighbor-solicit",
		"packet-too-big",
		"icmp type echo-request",
		"tcp dport 179",
		"udp dport 4784",
		"policy drop;",
	} {
		if !strings.Contains(ruleset, needle) {
			t.Fatalf("ruleset is missing %q", needle)
		}
	}

	if strings.Index(ruleset, "set blacklist4") > strings.Index(ruleset, "@blacklist4") {
		t.Fatal("sets must be declared before they are referenced")
	}
}

func TestParseCustomRuleBodiesKeepsOnlyOperatorRules(t *testing.T) {
	legacy := `table inet floofos {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		tcp dport 22 ct state new limit rate 5/minute accept comment "system-ssh"
		tcp dport 179 accept comment "system-bgp"
		ip saddr 10.0.0.0/8 tcp dport 8080 accept comment "mgmt-api" # handle 14
		tcp dport 23 drop comment "no-telnet" # handle 15
		counter log prefix "floofos-drop: " drop
	}
}`

	rules := parseCustomRuleBodies(legacy)

	if len(rules) != 2 {
		t.Fatalf("expected 2 operator rules, got %d: %+v", len(rules), rules)
	}

	for _, rule := range rules {
		if strings.Contains(rule, "system-") {
			t.Fatalf("a system rule was carried over: %q", rule)
		}
		if strings.Contains(rule, "handle") {
			t.Fatalf("the nft handle comment must be stripped: %q", rule)
		}
	}

	if !strings.Contains(rules[0], `comment "mgmt-api"`) || !strings.Contains(rules[0], "10.0.0.0/8") {
		t.Fatalf("rule body was mangled: %q", rules[0])
	}
}
