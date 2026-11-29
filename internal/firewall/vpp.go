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
	"strings"

	"github.com/floof-os/floofos-cli/internal/routing"
)

const TagPrefix = "floofos-"

var anyAddress = map[int]string{4: "0.0.0.0/0", 6: "::/0"}

func Tag(filter string) string {
	return TagPrefix + filter
}

func vppAction(action string) string {
	switch action {
	case "discard":
		return "deny"
	case "accept-stateful":
		return "permit+reflect"
	}
	return "permit"
}

func tcpFlagBits(flags string) (int, int) {
	value, mask := 0, 0
	for _, flag := range strings.Split(flags, ",") {
		name := strings.TrimPrefix(flag, "!")
		for index, known := range routing.TCPFlagNames {
			if known == name {
				mask |= 1 << index
				if name == flag {
					value |= 1 << index
				}
			}
		}
	}
	return value, mask
}

func vppPrefix(address string) string {
	return asPrefix(address).String()
}

func orAny(values []string) []string {
	if len(values) == 0 {
		return []string{""}
	}
	return values
}

func (c *Config) aclTermRules(term *Term) []string {
	var options []string
	if term.Protocol != "" {
		options = append(options, "proto "+ProtocolNumber(term.Protocol))
	}
	if term.ICMPType != "" {
		options = append(options, "sport "+term.ICMPType)
	}
	if term.ICMPCode != "" {
		options = append(options, "dport "+term.ICMPCode)
	}
	if term.TCPFlags != "" {
		value, mask := tcpFlagBits(term.TCPFlags)
		options = append(options, fmt.Sprintf("tcpflags %d mask %d", value, mask))
	}

	var rules []string
	for _, variant := range c.variants(term) {
		families := []int{variant.family}
		if variant.family == 0 {
			families = []int{4, 6}
		}
		for _, family := range families {
			sources, destinations := variant.sources, variant.destinations
			if len(sources) == 0 {
				sources = []string{anyAddress[family]}
			}
			if len(destinations) == 0 {
				destinations = []string{anyAddress[family]}
			}
			for _, source := range sources {
				for _, destination := range destinations {
					for _, sourcePort := range orAny(term.SourcePorts) {
						for _, destinationPort := range orAny(term.DestinationPorts) {
							parts := []string{vppAction(term.Action), "src", vppPrefix(source), "dst", vppPrefix(destination)}
							parts = append(parts, options...)
							if sourcePort != "" {
								parts = append(parts, "sport "+sourcePort)
							}
							if destinationPort != "" {
								parts = append(parts, "dport "+destinationPort)
							}
							rules = append(rules, strings.Join(parts, " "))
						}
					}
				}
			}
		}
	}
	return rules
}

func (c *Config) ACLRules(name string) []string {
	filter := c.Filters[name]
	var rules []string
	for _, term := range filter.Terms {
		rules = append(rules, c.aclTermRules(term)...)
	}
	rules = append(rules, "permit src ::/0 dst ::/0 proto 58 sport 133-136")
	if filter.DefaultAction == "accept" {
		rules = append(rules, "permit src 0.0.0.0/0 dst 0.0.0.0/0", "permit src ::/0 dst ::/0")
	}
	return rules
}

func (c *Config) ACLCommand(name string, index int) string {
	command := "set acl-plugin acl "
	if index >= 0 {
		command += fmt.Sprintf("index %d ", index)
	}
	return command + strings.Join(c.ACLRules(name), " , ") + " tag " + Tag(name)
}

func (c *Config) BootScript() string {
	lines := []string{"comment { FloofOS firewall filters, written by floof-cli at commit }"}
	indexes := map[string]int{}
	for index, name := range c.FilterNames() {
		indexes[name] = index
		lines = append(lines, c.ACLCommand(name, -1))
	}
	for _, name := range c.InterfaceNames() {
		binding := c.Interfaces[name]
		if binding.Input != "" {
			lines = append(lines, fmt.Sprintf("set acl-plugin interface %s input acl %d", name, indexes[binding.Input]))
		}
		if binding.Output != "" {
			lines = append(lines, fmt.Sprintf("set acl-plugin interface %s output acl %d", name, indexes[binding.Output]))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}
