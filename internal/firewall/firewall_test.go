/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package firewall

import (
	"strings"
	"testing"
)

var sampleStatements = []string{
	"set firewall control-plane management-source 192.0.2.0/24",
	"set firewall control-plane management-source 2001:db8:100::/48",
	`set firewall control-plane term 10 description "DNS from the NOC"`,
	"set firewall control-plane term 10 source-prefix-list NOC",
	"set firewall control-plane term 10 protocol udp",
	"set firewall control-plane term 10 destination-port 53",
	"set firewall control-plane term 10 action accept",
	"set firewall control-plane term 20 source 203.0.113.66",
	"set firewall control-plane term 20 action discard",
	"set firewall control-plane term 20 log enable",
	"set firewall control-plane term 30 protocol icmp",
	"set firewall control-plane term 30 icmp-type 8",
	"set firewall control-plane term 30 rate-limit 100/second",
	"set firewall control-plane term 30 action accept",
	"set firewall prefix-list NOC 198.51.100.0/24",
	"set firewall prefix-list NOC 2001:db8:200::/48",
	"set firewall prefix-list NOC 198.51.100.7",
	"set firewall filter EDGE-IN term 10 source 192.0.2.0/24",
	"set firewall filter EDGE-IN term 10 protocol tcp",
	"set firewall filter EDGE-IN term 10 destination-port 22",
	"set firewall filter EDGE-IN term 10 destination-port 179",
	"set firewall filter EDGE-IN term 10 action accept",
	"set firewall filter EDGE-IN term 20 protocol tcp",
	"set firewall filter EDGE-IN term 20 tcp-flags syn,!ack",
	"set firewall filter EDGE-IN term 20 action discard",
	"set firewall filter EDGE-IN term 30 family ipv6",
	"set firewall filter EDGE-IN term 30 action accept-stateful",
	"set firewall filter EDGE-IN default-action accept",
	"set firewall interface ge-1-0 input EDGE-IN",
}

var sampleSystem = System{
	SSHPort:         2298,
	SSHRateLimit:    5,
	TelnetPort:      23,
	TelnetRateLimit: 3,
	SNMP:            true,
	BGPNeighbors:    []string{"192.0.2.1", "2001:db8::1", "fe80::1%ge-1-0"},
	BFD:             true,
	OSPF:            Link{Enabled: true, Interfaces: []string{"ge-1-1"}},
	OSPFv3:          Link{Enabled: true, Interfaces: []string{"ge-*"}},
}

func buildSample(t *testing.T) *Config {
	t.Helper()
	built, errors := Build(sampleStatements)
	if len(errors) > 0 {
		t.Fatalf("build errors: %v", errors)
	}
	return built
}

func chain(ruleset, name string) string {
	start := strings.Index(ruleset, "\tchain "+name+" {\n")
	end := strings.Index(ruleset[start:], "\n\t}\n")
	return ruleset[start+len("\tchain "+name+" {\n") : start+end]
}

func TestControlPlaneTermsRenderToNftables(t *testing.T) {
	ruleset := buildSample(t).RenderNFT(sampleSystem)

	want := strings.Join([]string{
		`		ip saddr 198.51.100.0/24 udp dport 53 counter accept comment "term 10"`,
		`		ip6 saddr 2001:db8:200::/48 udp dport 53 counter accept comment "term 10"`,
		`		ip saddr 203.0.113.66 limit rate 10/second log prefix "floofos-term 20: " level info`,
		`		ip saddr 203.0.113.66 counter drop comment "term 20"`,
		`		meta nfproto ipv4 icmp type 8 limit rate 100/second counter accept comment "term 30"`,
	}, "\n")
	if got := chain(ruleset, "terms"); got != want {
		t.Fatalf("terms chain\n--- got\n%s\n--- want\n%s", got, want)
	}
}

func TestSystemRulesFollowTheConfiguration(t *testing.T) {
	ruleset := buildSample(t).RenderNFT(sampleSystem)

	want := strings.Join([]string{
		`		meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } counter accept comment "system ndp"`,
		`		meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter accept comment "system icmpv6"`,
		`		meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 10/second counter accept comment "system ping"`,
		`		meta l4proto icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } counter accept comment "system icmp"`,
		`		meta l4proto icmp icmp type echo-request limit rate 10/second counter accept comment "system ping"`,
		`		ip saddr 192.0.2.0/24 tcp dport 2298 ct state new limit rate 5/minute counter accept comment "system ssh"`,
		`		ip6 saddr 2001:db8:100::/48 tcp dport 2298 ct state new limit rate 5/minute counter accept comment "system ssh"`,
		`		ip saddr 192.0.2.0/24 tcp dport 23 ct state new limit rate 3/minute counter accept comment "system telnet"`,
		`		ip6 saddr 2001:db8:100::/48 tcp dport 23 ct state new limit rate 3/minute counter accept comment "system telnet"`,
		`		ip saddr 192.0.2.0/24 udp dport 161 counter accept comment "system snmp"`,
		`		ip6 saddr 2001:db8:100::/48 udp dport 161 counter accept comment "system snmp"`,
		`		ip saddr 192.0.2.1 tcp dport 179 counter accept comment "system bgp"`,
		`		ip6 saddr { 2001:db8::1, fe80::1 } tcp dport 179 counter accept comment "system bgp"`,
		`		udp dport { 3784, 3785, 4784 } counter accept comment "system bfd"`,
		`		iifname "ge-1-1" meta nfproto ipv4 meta l4proto 89 counter accept comment "system ospf"`,
		`		meta nfproto ipv6 meta l4proto 89 counter accept comment "system ospfv3"`,
	}, "\n")
	if got := chain(ruleset, "system"); got != want {
		t.Fatalf("system chain\n--- got\n%s\n--- want\n%s", got, want)
	}

	minimal, _ := Build(nil)
	system := chain(minimal.RenderNFT(System{SSHPort: 22, SSHRateLimit: 5}), "system")
	if !strings.Contains(system, `tcp dport 22 ct state new limit rate 5/minute counter accept comment "system ssh"`) ||
		strings.Contains(system, "telnet") || strings.Contains(system, "dport 179") || strings.Contains(system, "3784") || strings.Contains(system, "l4proto 89") {
		t.Fatalf("protocols that are not configured must stay closed:\n%s", system)
	}
}

func TestInputChainAppliesTheDefaultAction(t *testing.T) {
	built, _ := Build(nil)
	ruleset := built.RenderNFT(System{SSHPort: 22, SSHRateLimit: 5})

	if !strings.HasPrefix(ruleset, "#!/usr/sbin/nft -f\n\ntable inet floofos\ndelete table inet floofos\n") {
		t.Fatal("the ruleset must replace the table atomically")
	}
	input := chain(ruleset, "input")
	for _, line := range []string{
		"type filter hook input priority filter; policy drop;",
		`ip saddr @blacklist4 counter drop comment "login protection"`,
		"ct state established,related accept",
		"jump terms\n\t\tjump system",
		`limit rate 10/second burst 20 packets log prefix "floofos-drop: " level info`,
		`counter comment "default-action"`,
	} {
		if !strings.Contains(input, line) {
			t.Errorf("input chain misses %q:\n%s", line, input)
		}
	}
	if strings.Index(ruleset, "set blacklist4") > strings.Index(ruleset, "@blacklist4") {
		t.Fatal("the ban sets must be declared before they are used")
	}

	open, _ := Build([]string{"set firewall control-plane default-action accept"})
	input = chain(open.RenderNFT(System{SSHPort: 22, SSHRateLimit: 5}), "input")
	if !strings.Contains(input, "policy accept;") || strings.Contains(input, "floofos-drop") {
		t.Fatalf("default-action accept:\n%s", input)
	}

	quiet, _ := Build([]string{"set firewall control-plane log disable"})
	if strings.Contains(quiet.RenderNFT(System{SSHPort: 22, SSHRateLimit: 5}), "floofos-drop") {
		t.Fatal("log disable must remove the drop log")
	}
}

func TestFiltersRenderToVPPACLs(t *testing.T) {
	built := buildSample(t)

	want := []string{
		"permit src 192.0.2.0/24 dst 0.0.0.0/0 proto 6 dport 22",
		"permit src 192.0.2.0/24 dst 0.0.0.0/0 proto 6 dport 179",
		"deny src 0.0.0.0/0 dst 0.0.0.0/0 proto 6 tcpflags 2 mask 18",
		"deny src ::/0 dst ::/0 proto 6 tcpflags 2 mask 18",
		"permit+reflect src ::/0 dst ::/0",
		"permit src ::/0 dst ::/0 proto 58 sport 133-136",
		"permit src 0.0.0.0/0 dst 0.0.0.0/0",
		"permit src ::/0 dst ::/0",
	}
	if got := built.ACLRules("EDGE-IN"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ACL rules\n--- got\n%s\n--- want\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if got := built.ACLCommand("EDGE-IN", 4); !strings.HasPrefix(got, "set acl-plugin acl index 4 permit src 192.0.2.0/24") || !strings.HasSuffix(got, " , permit src ::/0 dst ::/0 tag floofos-EDGE-IN") {
		t.Fatalf("ACL command %q", got)
	}

	boot := built.BootScript()
	if !strings.Contains(boot, "set acl-plugin acl permit src 192.0.2.0/24") || !strings.HasSuffix(boot, "set acl-plugin interface ge-1-0 input acl 0\n") {
		t.Fatalf("boot script:\n%s", boot)
	}

	icmp, _ := Build([]string{
		"set firewall filter PING term 10 protocol icmpv6",
		"set firewall filter PING term 10 icmp-type 128",
		"set firewall filter PING term 10 destination 2001:db8::1",
		"set firewall filter PING term 10 action accept",
	})
	if got := icmp.ACLRules("PING")[0]; got != "permit src ::/0 dst 2001:db8::1/128 proto 58 sport 128" {
		t.Fatalf("ICMPv6 rule %q", got)
	}
}

func TestFirewallChecks(t *testing.T) {
	built, errors := Build([]string{
		"set firewall control-plane term 10 protocol udp",
		"set firewall control-plane term 20 destination-port 53",
		"set firewall control-plane term 20 action accept",
		"set firewall control-plane term 30 source-prefix-list MISSING",
		"set firewall control-plane term 30 action accept",
		"set firewall control-plane term 40 family ipv4",
		"set firewall control-plane term 40 source 2001:db8::1",
		"set firewall control-plane term 40 action accept",
		"set firewall control-plane term 50 source 192.0.2.1",
		"set firewall control-plane term 50 destination 2001:db8::1",
		"set firewall control-plane term 50 action accept",
		"set firewall control-plane term 60 icmp-type 8",
		"set firewall control-plane term 60 action accept",
		"set firewall control-plane term 70 protocol icmpv6",
		"set firewall control-plane term 70 family ipv4",
		"set firewall control-plane term 70 action accept",
		"set firewall prefix-list EMPTY description \"nothing yet\"",
		"set firewall filter EDGE term 10 source-prefix-list EMPTY",
		"set firewall filter EDGE term 10 action accept",
		"set firewall filter EDGE term 20 tcp-flags syn",
		"set firewall filter EDGE term 20 action discard",
		"set firewall filter DROP description \"drop everything\"",
		"set firewall interface ge-1-0 input MISSING",
		"set firewall interface ge-1-1 output DROP",
	})
	if len(errors) > 0 {
		t.Fatalf("build errors: %v", errors)
	}

	report := built.Check()
	wantErrors := []string{
		"firewall control-plane term 10: an action is required",
		"firewall control-plane term 20: source-port and destination-port need protocol tcp or udp",
		"firewall control-plane term 30: prefix-list MISSING is not defined",
		"firewall control-plane term 40: 2001:db8::1 is not an ipv4 address (family ipv4)",
		"firewall control-plane term 40: matches nothing, the sources, destinations, family and protocol have no address family in common",
		"firewall control-plane term 50: matches nothing, the sources, destinations, family and protocol have no address family in common",
		"firewall control-plane term 60: icmp-type and icmp-code need protocol icmp or icmpv6",
		"firewall control-plane term 70: protocol icmpv6 does not match family ipv4",
		"firewall filter EDGE term 10: prefix-list EMPTY has no addresses",
		"firewall filter EDGE term 20: tcp-flags needs protocol tcp",
		"firewall interface ge-1-0 input: filter MISSING is not defined",
	}
	if got := strings.Join(report.Errors, "\n"); got != strings.Join(wantErrors, "\n") {
		t.Fatalf("errors\n--- got\n%s\n--- want\n%s", got, strings.Join(wantErrors, "\n"))
	}
	if got := strings.Join(report.Warnings, "\n"); got != "firewall interface ge-1-1 output: filter DROP has no terms and drops every packet except IPv6 neighbor discovery" {
		t.Fatalf("warnings %q", got)
	}

	if report := buildSample(t).Check(); len(report.Errors)+len(report.Warnings) > 0 {
		t.Fatalf("the sample configuration has problems: %+v", report)
	}
}

func TestBuildRejectsInvalidStatements(t *testing.T) {
	_, errors := Build([]string{
		"set firewall control-plane term 10 protocol tcpp",
		"set firewall control-plane term 10 destination-port 70000",
		"set firewall control-plane term 10 source 192.0.2.1/24",
		"set firewall filter EDGE term 10 tcp-flags syn,psh,urgent",
		"set firewall control-plane term 10 rate-limit 10/day",
		"set firewall filter EDGE term 10 action reject",
		"set firewall filter EDGE term 10 rate-limit 10/second",
	})
	if len(errors) != 7 {
		t.Fatalf("expected 7 errors, got %v", errors)
	}
}

func TestOrderGroupsTheFirewallSections(t *testing.T) {
	ordered := Order([]string{
		"set firewall interface ge-1-0 input EDGE-IN",
		"set firewall filter EDGE-IN term 20 action discard",
		"set firewall control-plane term 100 action accept",
		"set firewall filter EDGE-IN term 10 action accept",
		"set firewall prefix-list NOC 192.0.2.0/24",
		"set firewall control-plane term 20 action accept",
		"set firewall filter EDGE-IN default-action accept",
		"set firewall control-plane default-action accept",
		"set protocols bgp asn 64512",
	})
	want := []string{
		"set firewall control-plane default-action accept",
		"set firewall control-plane term 20 action accept",
		"set firewall control-plane term 100 action accept",
		"set firewall prefix-list NOC 192.0.2.0/24",
		"set firewall filter EDGE-IN default-action accept",
		"set firewall filter EDGE-IN term 10 action accept",
		"set firewall filter EDGE-IN term 20 action discard",
		"set firewall interface ge-1-0 input EDGE-IN",
	}
	if strings.Join(ordered, "\n") != strings.Join(want, "\n") {
		t.Fatalf("order\n--- got\n%s\n--- want\n%s", strings.Join(ordered, "\n"), strings.Join(want, "\n"))
	}
}

func TestMatchSummary(t *testing.T) {
	built := buildSample(t)
	if got := built.Match(built.ControlPlane.Terms[0]); got != "udp from NOC port 53" {
		t.Fatalf("term 10: %q", got)
	}
	if got := built.Match(built.Filters["EDGE-IN"].Terms[1]); got != "tcp flags syn,!ack" {
		t.Fatalf("filter term 20: %q", got)
	}
}
