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
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/config"
)

type fakeVPP struct {
	acls     map[int]string
	input    map[string][]int
	output   map[string][]int
	commands []string
	next     int
}

func (f *fakeVPP) run(args ...string) string {
	command := strings.Join(args, " ")
	switch {
	case command == "show interface":
		return vppInterfaces("10", "1", "0") + "ge-1-1                            3      up          9000/0/0/0\n"
	case command == "show acl-plugin acl":
		var out strings.Builder
		for index := 0; index < f.next; index++ {
			if tag, found := f.acls[index]; found {
				out.WriteString(fmt.Sprintf("acl-index %d count 1 tag {%s}\n          0: ipv4 permit src 0.0.0.0/0 dst 0.0.0.0/0 proto 0 sport 0-65535 dport 0-65535\n", index, tag))
			}
		}
		return out.String()
	case command == "show acl-plugin interface":
		var out strings.Builder
		for name, index := range map[string]string{"ge-1-0": "1", "ge-1-1": "3"} {
			out.WriteString("sw_if_index " + index + ":\n")
			for direction, lists := range map[string]map[string][]int{"input": f.input, "output": f.output} {
				if len(lists[name]) > 0 {
					var values []string
					for _, acl := range lists[name] {
						values = append(values, fmt.Sprint(acl))
					}
					fmt.Fprintf(&out, "  %s acl(s): %s\n", direction, strings.Join(values, ", "))
				}
			}
		}
		return out.String()
	}

	f.commands = append(f.commands, command)
	fields := args
	switch {
	case strings.HasPrefix(command, "set acl-plugin acl index "):
		var index int
		fmt.Sscanf(fields[4], "%d", &index)
		f.acls[index] = fields[len(fields)-1]
	case strings.HasPrefix(command, "set acl-plugin acl "):
		f.acls[f.next] = fields[len(fields)-1]
		f.next++
		return fmt.Sprintf("ACL index:%d\n", f.next-1)
	case strings.HasPrefix(command, "set acl-plugin interface "):
		var index int
		fmt.Sscanf(fields[6], "%d", &index)
		lists := f.input
		if fields[4] == "output" {
			lists = f.output
		}
		if fields[len(fields)-1] == "del" {
			var kept []int
			for _, existing := range lists[fields[3]] {
				if existing != index {
					kept = append(kept, existing)
				}
			}
			lists[fields[3]] = kept
		} else {
			lists[fields[3]] = append(lists[fields[3]], index)
		}
	case strings.HasPrefix(command, "delete acl-plugin acl index "):
		var index int
		fmt.Sscanf(fields[4], "%d", &index)
		delete(f.acls, index)
	}
	return ""
}

func useFakeVPP(t *testing.T) *fakeVPP {
	t.Helper()
	fake := &fakeVPP{acls: map[int]string{}, input: map[string][]int{}, output: map[string][]int{}}
	previous := vppctl
	t.Cleanup(func() { vppctl = previous })
	vppctl = fake.run
	return fake
}

var firewallCandidate = []string{
	"set service ssh port 2298",
	"set protocols bgp asn 64512",
	"set protocols bgp peer transit-a remote-as 65000",
	"set protocols bgp peer transit-a neighbor 192.0.2.1",
	"set firewall control-plane term 10 source 198.51.100.0/24",
	"set firewall control-plane term 10 protocol udp",
	"set firewall control-plane term 10 destination-port 53",
	"set firewall control-plane term 10 action accept",
	"set firewall filter EDGE-IN term 10 protocol tcp",
	"set firewall filter EDGE-IN term 10 destination-port 179",
	"set firewall filter EDGE-IN term 10 source 192.0.2.1",
	"set firewall filter EDGE-IN term 10 action accept",
	"set firewall interface ge-1-0 input EDGE-IN",
}

func TestCommitAppliesTheFirewall(t *testing.T) {
	newTestSession(t, nil)
	fake := useFakeVPP(t)

	var nftCalls []string
	nft = func(args ...string) ([]byte, error) {
		nftCalls = append(nftCalls, strings.Join(args, " "))
		return nil, nil
	}

	if output := captureOutput(func() { applyFirewall(firewallCandidate) }); strings.Contains(output, "error") {
		t.Fatalf("applying the firewall failed:\n%s", output)
	}

	ruleset := fileContent(nftRulesFile)
	for _, line := range []string{
		`ip saddr 198.51.100.0/24 udp dport 53 counter accept comment "term 10"`,
		`tcp dport 2298 ct state new limit rate 5/minute counter accept comment "system ssh"`,
		`ip saddr 192.0.2.1 tcp dport 179 counter accept comment "system bgp"`,
	} {
		if !strings.Contains(ruleset, line) {
			t.Errorf("the nftables ruleset misses %q", line)
		}
	}
	if len(nftCalls) < 2 || !strings.HasPrefix(nftCalls[len(nftCalls)-2], "-c -f ") || !strings.HasPrefix(nftCalls[len(nftCalls)-1], "-f ") {
		t.Fatalf("the ruleset must be checked before it is loaded: %v", nftCalls)
	}

	want := []string{
		"set acl-plugin acl permit src 192.0.2.1/32 dst 0.0.0.0/0 proto 6 dport 179 , permit src ::/0 dst ::/0 proto 58 sport 133-136 tag floofos-EDGE-IN",
		"set acl-plugin interface ge-1-0 input acl 0",
	}
	if strings.Join(fake.commands, "\n") != strings.Join(want, "\n") {
		t.Fatalf("VPP commands\n--- got\n%s\n--- want\n%s", strings.Join(fake.commands, "\n"), strings.Join(want, "\n"))
	}

	if got := firewallRunningConfig(); !strings.HasPrefix(got, "set firewall control-plane term 10 source 198.51.100.0/24\n") || !strings.HasSuffix(got, "set firewall interface ge-1-0 input EDGE-IN\n!\n") {
		t.Fatalf("firewall running config:\n%s", got)
	}
	if boot := fileContent(firewallBootFile); !strings.HasSuffix(boot, "set acl-plugin interface ge-1-0 input acl 0\n") {
		t.Fatalf("boot script:\n%s", boot)
	}

	fake.commands = nil
	nftCalls = nil
	captureOutput(func() { applyFirewall(firewallCandidate) })
	if len(fake.commands) > 0 || len(nftCalls) > 1 {
		t.Fatalf("an unchanged firewall was applied again: vpp %v, nft %v", fake.commands, nftCalls)
	}
}

func TestFirewallReconcilesVPPWithoutTouchingOtherACLs(t *testing.T) {
	newTestSession(t, nil)
	fake := useFakeVPP(t)
	fake.acls = map[int]string{0: "cli", 1: "floofos-OLD", 2: "floofos-EDGE-IN", 3: "floofos-EDGE-IN"}
	fake.next = 4
	fake.input["ge-1-0"] = []int{0, 1}
	fake.output["ge-1-1"] = []int{1, 3}

	if output := captureOutput(func() { applyFirewall(firewallCandidate) }); strings.Contains(output, "error") {
		t.Fatalf("applying the firewall failed:\n%s", output)
	}

	want := []string{
		"set acl-plugin acl index 2 permit src 192.0.2.1/32 dst 0.0.0.0/0 proto 6 dport 179 , permit src ::/0 dst ::/0 proto 58 sport 133-136 tag floofos-EDGE-IN",
		"set acl-plugin interface ge-1-0 input acl 1 del",
		"set acl-plugin interface ge-1-0 input acl 2",
		"set acl-plugin interface ge-1-1 output acl 1 del",
		"set acl-plugin interface ge-1-1 output acl 3 del",
		"delete acl-plugin acl index 1",
		"delete acl-plugin acl index 3",
	}
	if strings.Join(fake.commands, "\n") != strings.Join(want, "\n") {
		t.Fatalf("VPP commands\n--- got\n%s\n--- want\n%s", strings.Join(fake.commands, "\n"), strings.Join(want, "\n"))
	}
	if fake.acls[0] != "cli" || strings.Join(strings.Fields(fmt.Sprint(fake.input["ge-1-0"])), " ") != "[0 2]" {
		t.Fatalf("the ACL that FloofOS does not manage was touched: acls %v input %v", fake.acls, fake.input)
	}

	fake.commands = nil
	captureOutput(func() { applyFirewall([]string{"set service ssh port 22"}) })
	if !strings.Contains(strings.Join(fake.commands, "\n"), "set acl-plugin interface ge-1-0 input acl 2 del\ndelete acl-plugin acl index 2") {
		t.Fatalf("removing the filter: %v", fake.commands)
	}
	if fileContent(firewallStatementsFile) != "" || fileContent(firewallBootFile) != "comment { FloofOS firewall filters, written by floof-cli at commit }\n" {
		t.Fatal("an empty firewall keeps only the comment of the boot script, which bootstrap.vpp executes")
	}
}

func TestFirewallChecksRunBeforeTheCommit(t *testing.T) {
	newTestSession(t, nil)
	useFakeVPP(t)

	candidate := append(append([]string{}, firewallCandidate...),
		"set firewall interface ge-9-9 output EDGE-IN",
		"set firewall filter BROKEN term 5 source-port 80",
		"set firewall filter BROKEN term 5 action discard",
	)
	output := captureOutput(func() {
		if checkFirewall(candidate) {
			t.Error("a broken firewall passed the check")
		}
	})
	for _, line := range []string{
		"error: firewall filter BROKEN term 5: source-port and destination-port need protocol tcp or udp",
		"warning: firewall interface ge-9-9: no such VPP interface yet",
		"warning: firewall interface ge-1-0 input also filters traffic to this router",
	} {
		if !strings.Contains(output, line) {
			t.Errorf("check output misses %q:\n%s", line, output)
		}
	}

	output = captureOutput(func() { applyFirewall(candidate) })
	if !strings.Contains(output, "error: firewall interface ge-9-9: no such VPP interface") {
		t.Fatalf("a missing interface must stop the commit:\n%s", output)
	}

	nft = func(args ...string) ([]byte, error) {
		if args[0] == "-c" {
			return []byte("Error: syntax error"), fmt.Errorf("exit status 1")
		}
		return nil, nil
	}
	output = captureOutput(func() {
		if checkFirewall(firewallCandidate) {
			t.Error("an nftables syntax error passed the check")
		}
	})
	if !strings.Contains(output, "nftables rejected the control plane rules: Error: syntax error") {
		t.Fatalf("nft output:\n%s", output)
	}
}

func TestFirewallStatementsUseTheGrammar(t *testing.T) {
	newTestSession(t, nil)

	for statement, want := range map[string]string{
		"set firewall control-plane term 10 action allow":       "expected accept or discard or reject",
		"set firewall filter EDGE-IN term 10 action reject":     "expected accept or discard or accept-stateful",
		"set firewall control-plane term 70000 action accept":   "expected a number between 1 and 65535",
		"set firewall control-plane term 10 source 192.0.2.1/8": "host bits are set, use 192.0.0.0/8",
		"set firewall filter EDGE-IN term 10 protocol tcpp":     "expected a protocol name such as tcp or a number 0-255",
		"set firewall prefix-list NOC 10.0.0.0/33":              "expected an IP address or a prefix",
	} {
		output := captureOutput(func() { stageConfigStatement(statement) })
		if !strings.Contains(output, want) {
			t.Errorf("%s: %q, want %q", statement, output, want)
		}
	}
	if configSession.Count() != 0 {
		t.Fatalf("invalid statements reached the candidate: %v", configSession.Candidate())
	}

	captureOutput(func() { stageConfigStatement("set firewall control-plane term 10 source 192.0.2.7/32") })
	if candidate := configSession.Candidate(); len(candidate) != 1 || candidate[0] != "set firewall control-plane term 10 source 192.0.2.7" {
		t.Fatalf("host prefixes are stored as addresses: %v", candidate)
	}

	pending, unsupported := orderedStatements(config.Diff(configSession.Candidate(), nil), nil)
	if len(unsupported) > 0 || len(pending) != 1 || pending[0] != "delete firewall control-plane term 10 source 192.0.2.7" {
		t.Fatalf("removing a firewall statement: pending %v unsupported %v", pending, unsupported)
	}
}

func TestFirewallCompletionOffersFiltersAndInterfaces(t *testing.T) {
	newTestSession(t, []string{"set firewall filter EDGE-IN default-action accept", "set firewall prefix-list NOC 192.0.2.0/24"})
	useFakeVPP(t)

	assertContains(t, completionsFor(t, ConfigurationMode, "set firewall interface "), "set firewall interface ge-1-0")
	assertContains(t, completionsFor(t, ConfigurationMode, "set firewall interface ge-1-0 input "), "set firewall interface ge-1-0 input EDGE-IN")
	assertContains(t, completionsFor(t, ConfigurationMode, "set firewall control-plane term 10 source-prefix-list "), "set firewall control-plane term 10 source-prefix-list NOC")
	assertContains(t, completionsFor(t, ConfigurationMode, "set firewall filter EDGE-IN term 10 protocol "), "set firewall filter EDGE-IN term 10 protocol tcp")
	assertContains(t, completionsFor(t, ConfigurationMode, "set fi"), "set firewall")

	help := captureOutput(func() { showHelp("set firewall interface ge-1-0 input ?") })
	if !strings.Contains(help, "EDGE-IN") {
		t.Fatalf("defined filters are not listed:\n%s", help)
	}
}

func TestVppcfgDumpLosesItsACLs(t *testing.T) {
	newTestSession(t, nil)
	dump := "acls:\n  vppacl0:\n    description: tag floofos-EDGE-IN\n    terms:\n    - action: permit\n      source-port: 0-65535\ninterfaces:\n  ge-1-0:\n    mtu: 9000\nsflow: {}\n"
	if err := os.WriteFile(vppcfgDumpFile, []byte(dump), 0644); err != nil {
		t.Fatal(err)
	}
	if err := stripVppcfgACLs(); err != nil {
		t.Fatal(err)
	}
	if got := fileContent(vppcfgDumpFile); got != "interfaces:\n  ge-1-0:\n    mtu: 9000\nsflow: {}\n" {
		t.Fatalf("dump after stripping:\n%s", got)
	}
}

func TestFirewallSystemFollowsTheCandidate(t *testing.T) {
	system := firewallSystem([]string{
		"set service ssh port 2298",
		"set service ssh rate-limit 12",
		"set service telnet",
		"set service telnet port 2323",
		"set service snmp community n0c",
		"set protocols bgp peer transit-a neighbor 192.0.2.1",
		"set protocols bgp peer ix-rs neighbor 2001:db8::1",
		"set protocols bgp peer ix-rs session bfd enable",
		"set protocols ospf area 0 interface ge-1-1",
	})
	if system.SSHPort != 2298 || system.SSHRateLimit != 12 || system.TelnetPort != 2323 || !system.SNMP || !system.BFD ||
		strings.Join(system.BGPNeighbors, " ") != "2001:db8::1 192.0.2.1" || !system.OSPF.Enabled || strings.Join(system.OSPF.Interfaces, " ") != "ge-1-1" || system.OSPFv3.Enabled {
		t.Fatalf("system %+v", system)
	}

	if telnet := firewallSystem([]string{"set service telnet port 2323"}); telnet.TelnetPort != 0 {
		t.Fatal("telnet options alone must not open the port")
	}
}

func TestShowFirewallControlPlaneReadsTheCounters(t *testing.T) {
	newTestSession(t, nil)
	useFakeVPP(t)
	if err := os.WriteFile(firewallStatementsFile, []byte(strings.Join(firewallCandidate[4:8], "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	nft = func(args ...string) ([]byte, error) {
		return []byte(`table inet floofos {
	chain terms {
		ip saddr 198.51.100.0/24 udp dport 53 counter packets 7 bytes 512 accept comment "term 10"
	}
	chain system {
		tcp dport 22 ct state new limit rate 5/minute counter packets 3 bytes 180 accept comment "system ssh"
		meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 10/second counter packets 2 bytes 208 accept comment "system ping"
		meta l4proto icmp icmp type echo-request limit rate 10/second counter packets 5 bytes 420 accept comment "system ping"
	}
	chain input {
		ip saddr @blacklist4 counter packets 1 bytes 60 drop comment "login protection"
		counter packets 41 bytes 2460 comment "default-action"
	}
}`), nil
	}

	output := captureOutput(showFirewallControlPlane)
	for _, pattern := range []string{
		"Default action: discard (logged)",
		"Management source: every source",
		"10       udp from 198.51.100.0/24 port 53",
		"system   ping ICMP and ICMPv6 echo request, 10/second",
		"system   ssh tcp/22 from every source, 5 new/minute",
		"default  everything else",
	} {
		if !strings.Contains(output, pattern) {
			t.Errorf("output misses %q:\n%s", pattern, output)
		}
	}
	for prefix, packets := range map[string]string{"10 ": "7", "system   ping": "7", "banned": "1", "default": "41"} {
		found := false
		for _, line := range strings.Split(output, "\n") {
			if fields := strings.Fields(line); strings.HasPrefix(line, prefix) && len(fields) >= 2 && fields[len(fields)-2] == packets {
				found = true
			}
		}
		if !found {
			t.Errorf("the %q row should count %s packets:\n%s", prefix, packets, output)
		}
	}
}

func TestFirewallLogIsReadFromTheKernel(t *testing.T) {
	journal := strings.Join([]string{
		"2026-11-28T10:00:01+0700 floofos kernel: floofos-drop: IN=ge-1-0 OUT= MAC=00 SRC=198.51.100.9 DST=192.0.2.1 LEN=60 PROTO=TCP SPT=51234 DPT=23 SYN",
		"2026-11-28T10:00:02+0700 floofos kernel: e1000: link up",
		"2026-11-28T10:00:05+0700 floofos kernel: floofos-term 20: IN=ge-1-0 OUT= SRC=203.0.113.66 DST=192.0.2.1 LEN=84 PROTO=ICMP TYPE=8 CODE=0",
		"2026-11-28T10:00:07+0700 floofos kernel: floofos-drop: IN=ge-1-0 OUT= SRC=fe80:0000:0000:0000:020a:f7ff:fe39:29d0 DST=ff02:0000:0000:0000:0000:0000:0000:0001 LEN=80 PROTO=UDP SPT=5678 DPT=5678",
	}, "\n")
	rows := firewallLogRows(journal, 50)
	want := [][]string{
		{"2026-11-28 10:00:01", "ge-1-0", "198.51.100.9", "192.0.2.1", "TCP", "23", "default-action"},
		{"2026-11-28 10:00:05", "ge-1-0", "203.0.113.66", "192.0.2.1", "ICMP", "type 8", "term 20"},
		{"2026-11-28 10:00:07", "ge-1-0", "fe80::20a:f7ff:fe39:29d0", "ff02::1", "UDP", "5678", "default-action"},
	}
	if fmt.Sprint(rows) != fmt.Sprint(want) {
		t.Fatalf("rows\n--- got\n%v\n--- want\n%v", rows, want)
	}
	if last := firewallLogRows(journal, 1); len(last) != 1 || last[0][6] != "default-action" {
		t.Fatalf("last 1: %v", last)
	}
}
