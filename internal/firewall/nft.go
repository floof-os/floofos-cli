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
	"fmt"
	"net/netip"
	"strings"
)

type Link struct {
	Enabled    bool
	Interfaces []string
}

type System struct {
	SSHPort         int
	SSHRateLimit    int
	TelnetPort      int
	TelnetRateLimit int
	SNMP            bool
	BGPNeighbors    []string
	BFD             bool
	OSPF            Link
	OSPFv3          Link
}

type SystemRule struct {
	Name        string
	Match       string
	Description string
}

func setExpression(values []string) string {
	if len(values) == 1 {
		return values[0]
	}
	return "{ " + strings.Join(values, ", ") + " }"
}

func ipKeyword(family int) string {
	if family == 6 {
		return "ip6"
	}
	return "ip"
}

func tcpFlagsMatch(flags string) string {
	var set, mask []string
	for _, flag := range strings.Split(flags, ",") {
		name := strings.TrimPrefix(flag, "!")
		mask = append(mask, name)
		if name == flag {
			set = append(set, name)
		}
	}
	value := "0x0"
	if len(set) > 0 {
		value = strings.Join(set, " | ")
	}
	return fmt.Sprintf("tcp flags & (%s) == %s", strings.Join(mask, " | "), value)
}

func protocolMatch(term *Term) []string {
	switch {
	case usesPorts(term):
		var parts []string
		if len(term.SourcePorts) > 0 {
			parts = append(parts, term.Protocol+" sport "+setExpression(term.SourcePorts))
		}
		if len(term.DestinationPorts) > 0 {
			parts = append(parts, term.Protocol+" dport "+setExpression(term.DestinationPorts))
		}
		return parts
	case term.Protocol == "icmp" || term.Protocol == "icmpv6":
		var parts []string
		if term.ICMPType != "" {
			parts = append(parts, term.Protocol+" type "+term.ICMPType)
		}
		if term.ICMPCode != "" {
			parts = append(parts, term.Protocol+" code "+term.ICMPCode)
		}
		if len(parts) == 0 {
			if term.Protocol == "icmp" {
				return []string{"meta l4proto icmp"}
			}
			return []string{"meta l4proto ipv6-icmp"}
		}
		return parts
	case term.Protocol == "tcp" || term.Protocol == "udp":
		return []string{"meta l4proto " + term.Protocol}
	case term.Protocol != "":
		return []string{"meta l4proto " + ProtocolNumber(term.Protocol)}
	}
	return nil
}

type variant struct {
	family       int
	sources      []string
	destinations []string
}

func (c *Config) variants(term *Term) []variant {
	sources := c.addresses(term.Sources, term.SourceLists)
	destinations := c.addresses(term.Destinations, term.DestinationLists)

	if len(sources)+len(destinations) == 0 {
		switch families := c.termFamilies(term); len(families) {
		case 0:
			return nil
		case 1:
			return []variant{{family: families[0]}}
		}
		return []variant{{}}
	}

	var variants []variant
	for _, family := range c.termFamilies(term) {
		variants = append(variants, variant{family: family, sources: byFamily(sources, family), destinations: byFamily(destinations, family)})
	}
	return variants
}

func nftVerdict(term *Term) string {
	switch term.Action {
	case "discard":
		return "drop"
	case "reject":
		if term.Protocol == "tcp" {
			return "reject with tcp reset"
		}
		return "reject"
	}
	return "accept"
}

func (c *Config) nftTermRules(term *Term) []string {
	var rules []string
	for _, variant := range c.variants(term) {
		var match []string
		ip := ipKeyword(variant.family)
		if variant.family != 0 && len(variant.sources)+len(variant.destinations) == 0 {
			match = append(match, "meta nfproto ipv"+fmt.Sprint(variant.family))
		}
		if len(variant.sources) > 0 {
			match = append(match, ip+" saddr "+setExpression(variant.sources))
		}
		if len(variant.destinations) > 0 {
			match = append(match, ip+" daddr "+setExpression(variant.destinations))
		}
		match = append(match, protocolMatch(term)...)
		if term.TCPFlags != "" {
			match = append(match, tcpFlagsMatch(term.TCPFlags))
		}

		prefix := strings.Join(match, " ")
		if prefix != "" {
			prefix += " "
		}
		if term.Log {
			rules = append(rules, fmt.Sprintf(`%slimit rate 10/second log prefix "floofos-term %d: " level info`, prefix, term.Sequence))
		}
		if term.RateLimit != "" {
			prefix += "limit rate " + term.RateLimit + " "
		}
		rules = append(rules, fmt.Sprintf(`%scounter %s comment "term %d"`, prefix, nftVerdict(term), term.Sequence))
	}
	return rules
}

func managementRules(sources []string, match, name, description string) []SystemRule {
	if len(sources) == 0 {
		return []SystemRule{{name, match, description}}
	}
	var rules []SystemRule
	for _, family := range []int{4, 6} {
		if matching := byFamily(sources, family); len(matching) > 0 {
			rules = append(rules, SystemRule{name, ipKeyword(family) + " saddr " + setExpression(matching) + " " + match, description})
		}
	}
	return rules
}

func sourceText(sources []string) string {
	if len(sources) == 0 {
		return "every source"
	}
	return strings.Join(collapse(sources), ", ")
}

func plainNames(names []string) bool {
	if len(names) == 0 {
		return false
	}
	for _, name := range names {
		if strings.ContainsAny(name, "*?[") {
			return false
		}
	}
	return true
}

func ospfRule(link Link, family int, name string) []SystemRule {
	if !link.Enabled {
		return nil
	}
	match := fmt.Sprintf("meta nfproto ipv%d meta l4proto 89", family)
	description := "protocol 89 on every interface"
	if plainNames(link.Interfaces) {
		quoted := make([]string, len(link.Interfaces))
		for index, interfaceName := range link.Interfaces {
			quoted[index] = `"` + interfaceName + `"`
		}
		match = "iifname " + setExpression(quoted) + " " + match
		description = "protocol 89 on " + strings.Join(link.Interfaces, ", ")
	}
	return []SystemRule{{name, match, description}}
}

func (c *Config) SystemRules(system System) []SystemRule {
	rules := []SystemRule{
		{"ndp", "meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect }", "IPv6 neighbor discovery"},
		{"icmpv6", "meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem }", "ICMPv6 errors"},
		{"ping", "meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 10/second", "ICMP and ICMPv6 echo request, 10/second"},
		{"icmp", "meta l4proto icmp icmp type { destination-unreachable, time-exceeded, parameter-problem }", "ICMP errors"},
		{"ping", "meta l4proto icmp icmp type echo-request limit rate 10/second", "ICMP and ICMPv6 echo request, 10/second"},
	}

	management := c.ControlPlane.ManagementSource
	rules = append(rules, managementRules(management, fmt.Sprintf("tcp dport %d ct state new limit rate %d/minute", system.SSHPort, system.SSHRateLimit),
		"ssh", fmt.Sprintf("tcp/%d from %s, %d new/minute", system.SSHPort, sourceText(management), system.SSHRateLimit))...)
	if system.TelnetPort > 0 {
		rules = append(rules, managementRules(management, fmt.Sprintf("tcp dport %d ct state new limit rate %d/minute", system.TelnetPort, system.TelnetRateLimit),
			"telnet", fmt.Sprintf("tcp/%d from %s, %d new/minute", system.TelnetPort, sourceText(management), system.TelnetRateLimit))...)
	}
	if system.SNMP {
		rules = append(rules, managementRules(management, "udp dport 161", "snmp", "udp/161 from "+sourceText(management))...)
	}

	var neighbors []string
	for _, neighbor := range system.BGPNeighbors {
		if address, err := netip.ParseAddr(neighbor); err == nil {
			neighbors = append(neighbors, address.WithZone("").String())
		}
	}
	neighbors = collapse(neighbors)
	count := fmt.Sprintf("tcp/179 from %d configured neighbors", len(neighbors))
	if len(neighbors) == 1 {
		count = "tcp/179 from the configured neighbor"
	}
	for _, family := range []int{4, 6} {
		if matching := byFamily(neighbors, family); len(matching) > 0 {
			rules = append(rules, SystemRule{"bgp", ipKeyword(family) + " saddr " + setExpression(matching) + " tcp dport 179", count})
		}
	}

	if system.BFD {
		rules = append(rules, SystemRule{"bfd", "udp dport { 3784, 3785, 4784 }", "udp/3784-3785 and udp/4784"})
	}
	rules = append(rules, ospfRule(system.OSPF, 4, "ospf")...)
	rules = append(rules, ospfRule(system.OSPFv3, 6, "ospfv3")...)
	return rules
}

func (c *Config) RenderNFT(system System) string {
	var b strings.Builder

	b.WriteString("#!/usr/sbin/nft -f\n\n")
	b.WriteString("table inet floofos\n")
	b.WriteString("delete table inet floofos\n\n")
	b.WriteString("table inet floofos {\n")
	b.WriteString("\tset blacklist4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n\n")
	b.WriteString("\tset blacklist6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n\n")

	b.WriteString("\tchain terms {\n")
	for _, term := range c.ControlPlane.Terms {
		for _, rule := range c.nftTermRules(term) {
			b.WriteString("\t\t" + rule + "\n")
		}
	}
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain system {\n")
	for _, rule := range c.SystemRules(system) {
		b.WriteString(fmt.Sprintf("\t\t%s counter accept comment \"system %s\"\n", rule.Match, rule.Name))
	}
	b.WriteString("\t}\n\n")

	policy := "drop"
	if c.ControlPlane.DefaultAction == "accept" {
		policy = "accept"
	}
	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority filter; policy " + policy + ";\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	b.WriteString("\t\tip saddr @blacklist4 counter drop comment \"login protection\"\n")
	b.WriteString("\t\tip6 saddr @blacklist6 counter drop comment \"login protection\"\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tct state invalid counter drop comment \"invalid\"\n")
	b.WriteString("\t\tjump terms\n")
	b.WriteString("\t\tjump system\n")
	if policy == "drop" && c.ControlPlane.Log {
		b.WriteString("\t\tlimit rate 10/second burst 20 packets log prefix \"floofos-drop: \" level info\n")
	}
	b.WriteString("\t\tcounter comment \"default-action\"\n")
	b.WriteString("\t}\n\n")

	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n\t}\n\n")
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n")
	b.WriteString("}\n")
	return b.String()
}
