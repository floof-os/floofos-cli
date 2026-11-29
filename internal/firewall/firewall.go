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
	"sort"
	"strconv"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/routing"
)

type Term struct {
	Sequence         int
	Description      string
	Family           string
	Sources          []string
	SourceLists      []string
	Destinations     []string
	DestinationLists []string
	Protocol         string
	SourcePorts      []string
	DestinationPorts []string
	ICMPType         string
	ICMPCode         string
	TCPFlags         string
	RateLimit        string
	Log              bool
	Action           string
}

type ControlPlane struct {
	DefaultAction    string
	Log              bool
	ManagementSource []string
	Terms            []*Term
}

type Filter struct {
	Name          string
	Description   string
	DefaultAction string
	Terms         []*Term
}

type Binding struct {
	Input  string
	Output string
}

type PrefixList struct {
	Description string
	Entries     []string
}

type Config struct {
	ControlPlane ControlPlane
	Filters      map[string]*Filter
	Interfaces   map[string]*Binding
	PrefixLists  map[string]*PrefixList
}

type Report struct {
	Errors   []string
	Warnings []string
}

func (r *Report) errorf(format string, args ...interface{}) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

func (r *Report) warnf(format string, args ...interface{}) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

func unquote(value string) string {
	text, err := routing.Unquote(value)
	if err != nil {
		return value
	}
	return text
}

func termOf(terms map[int]*Term, sequence string) *Term {
	number, _ := strconv.Atoi(sequence)
	if terms[number] == nil {
		terms[number] = &Term{Sequence: number}
	}
	return terms[number]
}

func (t *Term) set(key, value string) {
	switch key {
	case "description":
		t.Description = unquote(value)
	case "family":
		t.Family = value
	case "source":
		t.Sources = append(t.Sources, value)
	case "source-prefix-list":
		t.SourceLists = append(t.SourceLists, value)
	case "destination":
		t.Destinations = append(t.Destinations, value)
	case "destination-prefix-list":
		t.DestinationLists = append(t.DestinationLists, value)
	case "protocol":
		t.Protocol = value
	case "source-port":
		t.SourcePorts = append(t.SourcePorts, value)
	case "destination-port":
		t.DestinationPorts = append(t.DestinationPorts, value)
	case "icmp-type":
		t.ICMPType = value
	case "icmp-code":
		t.ICMPCode = value
	case "tcp-flags":
		t.TCPFlags = value
	case "rate-limit":
		t.RateLimit = value
	case "log":
		t.Log = value == "enable"
	case "action":
		t.Action = value
	}
}

func sortedTerms(terms map[int]*Term) []*Term {
	var sorted []*Term
	for _, term := range terms {
		sorted = append(sorted, term)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Sequence < sorted[j].Sequence })
	return sorted
}

func Build(statements []string) (*Config, []error) {
	built := &Config{
		ControlPlane: ControlPlane{DefaultAction: "discard", Log: true},
		Filters:      map[string]*Filter{},
		Interfaces:   map[string]*Binding{},
		PrefixLists:  map[string]*PrefixList{},
	}
	controlTerms := map[int]*Term{}
	filterTerms := map[string]map[int]*Term{}

	var errors []error
	for _, statement := range statements {
		if !routing.IsFirewallStatement(statement) {
			continue
		}
		parsed, err := routing.Decode(statement)
		if err != nil {
			errors = append(errors, fmt.Errorf("%s: %v", statement, err))
			continue
		}

		tokens := parsed.Tokens
		value := ""
		if len(parsed.Values) > 0 {
			value = parsed.Values[len(parsed.Values)-1]
		}

		switch tokens[1] {
		case "control-plane":
			if tokens[2] == "term" {
				termOf(controlTerms, tokens[3]).set(tokens[4], value)
				continue
			}
			switch tokens[2] {
			case "default-action":
				built.ControlPlane.DefaultAction = value
			case "log":
				built.ControlPlane.Log = value == "enable"
			case "management-source":
				built.ControlPlane.ManagementSource = append(built.ControlPlane.ManagementSource, value)
			}
		case "filter":
			filter := built.Filters[tokens[2]]
			if filter == nil {
				filter = &Filter{Name: tokens[2], DefaultAction: "discard"}
				built.Filters[tokens[2]] = filter
				filterTerms[tokens[2]] = map[int]*Term{}
			}
			switch tokens[3] {
			case "term":
				termOf(filterTerms[tokens[2]], tokens[4]).set(tokens[5], value)
			case "description":
				filter.Description = unquote(value)
			case "default-action":
				filter.DefaultAction = value
			}
		case "interface":
			binding := built.Interfaces[tokens[2]]
			if binding == nil {
				binding = &Binding{}
				built.Interfaces[tokens[2]] = binding
			}
			if tokens[3] == "input" {
				binding.Input = value
			} else {
				binding.Output = value
			}
		case "prefix-list":
			list := built.PrefixLists[tokens[2]]
			if list == nil {
				list = &PrefixList{}
				built.PrefixLists[tokens[2]] = list
			}
			if tokens[3] == "description" {
				list.Description = unquote(value)
			} else {
				list.Entries = append(list.Entries, value)
			}
		}
	}

	built.ControlPlane.Terms = sortedTerms(controlTerms)
	for name, terms := range filterTerms {
		built.Filters[name].Terms = sortedTerms(terms)
	}
	return built, errors
}

func (c *Config) Empty() bool {
	return len(c.ControlPlane.Terms) == 0 && len(c.Filters) == 0 && len(c.Interfaces) == 0 && len(c.PrefixLists) == 0 &&
		c.ControlPlane.DefaultAction == "discard" && c.ControlPlane.Log && len(c.ControlPlane.ManagementSource) == 0
}

func (c *Config) FilterNames() []string {
	var names []string
	for name := range c.Filters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Config) InterfaceNames() []string {
	var names []string
	for name := range c.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Config) PrefixListNames() []string {
	var names []string
	for name := range c.PrefixLists {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Config) FilterInterfaces(name string) []string {
	var used []string
	for _, interfaceName := range c.InterfaceNames() {
		binding := c.Interfaces[interfaceName]
		if binding.Input == name {
			used = append(used, interfaceName+" input")
		}
		if binding.Output == name {
			used = append(used, interfaceName+" output")
		}
	}
	return used
}

func family(address string) int {
	if prefix, err := netip.ParsePrefix(address); err == nil {
		if prefix.Addr().Is4() {
			return 4
		}
		return 6
	}
	if parsed, err := netip.ParseAddr(address); err == nil && parsed.Is4() {
		return 4
	}
	return 6
}

func asPrefix(address string) netip.Prefix {
	if prefix, err := netip.ParsePrefix(address); err == nil {
		return prefix
	}
	parsed, _ := netip.ParseAddr(address)
	return netip.PrefixFrom(parsed, parsed.BitLen())
}

func collapse(addresses []string) []string {
	var prefixes []netip.Prefix
	for _, address := range addresses {
		prefixes = append(prefixes, asPrefix(address))
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Less(prefixes[j].Addr())
	})

	var kept []netip.Prefix
	for _, prefix := range prefixes {
		covered := false
		for _, existing := range kept {
			if existing.Bits() <= prefix.Bits() && existing.Contains(prefix.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, prefix)
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].Addr() != kept[j].Addr() {
			return kept[i].Addr().Less(kept[j].Addr())
		}
		return kept[i].Bits() < kept[j].Bits()
	})

	collapsed := make([]string, 0, len(kept))
	for _, prefix := range kept {
		if prefix.IsSingleIP() {
			collapsed = append(collapsed, prefix.Addr().String())
		} else {
			collapsed = append(collapsed, prefix.String())
		}
	}
	return collapsed
}

func (c *Config) addresses(direct, lists []string) []string {
	addresses := append([]string{}, direct...)
	for _, name := range lists {
		if list := c.PrefixLists[name]; list != nil {
			addresses = append(addresses, list.Entries...)
		}
	}
	return addresses
}

func byFamily(addresses []string, wanted int) []string {
	var matching []string
	for _, address := range addresses {
		if family(address) == wanted {
			matching = append(matching, address)
		}
	}
	return collapse(matching)
}

func (c *Config) termFamilies(term *Term) []int {
	allowed := map[int]bool{4: true, 6: true}
	switch {
	case term.Family == "ipv4" || term.Protocol == "icmp":
		allowed[6] = false
	case term.Family == "ipv6" || term.Protocol == "icmpv6":
		allowed[4] = false
	}

	for _, side := range [][]string{c.addresses(term.Sources, term.SourceLists), c.addresses(term.Destinations, term.DestinationLists)} {
		if len(side) == 0 {
			continue
		}
		present := map[int]bool{}
		for _, address := range side {
			present[family(address)] = true
		}
		allowed[4] = allowed[4] && present[4]
		allowed[6] = allowed[6] && present[6]
	}

	var families []int
	for _, candidate := range []int{4, 6} {
		if allowed[candidate] {
			families = append(families, candidate)
		}
	}
	return families
}

func usesPorts(term *Term) bool {
	return len(term.SourcePorts)+len(term.DestinationPorts) > 0
}

func (c *Config) checkTerm(report *Report, label string, term *Term) {
	if term.Action == "" {
		report.errorf("%s: an action is required", label)
	}

	for _, name := range append(append([]string{}, term.SourceLists...), term.DestinationLists...) {
		list := c.PrefixLists[name]
		switch {
		case list == nil:
			report.errorf("%s: prefix-list %s is not defined", label, name)
		case len(list.Entries) == 0:
			report.errorf("%s: prefix-list %s has no addresses", label, name)
		}
	}

	if term.Family != "" {
		for _, address := range append(append([]string{}, term.Sources...), term.Destinations...) {
			if "ipv"+strconv.Itoa(family(address)) != term.Family {
				report.errorf("%s: %s is not an %s address (family %s)", label, address, term.Family, term.Family)
			}
		}
	}

	switch {
	case usesPorts(term) && term.Protocol != "tcp" && term.Protocol != "udp":
		report.errorf("%s: source-port and destination-port need protocol tcp or udp", label)
	case (term.ICMPType != "" || term.ICMPCode != "") && term.Protocol != "icmp" && term.Protocol != "icmpv6":
		report.errorf("%s: icmp-type and icmp-code need protocol icmp or icmpv6", label)
	case term.TCPFlags != "" && term.Protocol != "tcp":
		report.errorf("%s: tcp-flags needs protocol tcp", label)
	case term.Protocol == "icmp" && term.Family == "ipv6", term.Protocol == "icmpv6" && term.Family == "ipv4":
		report.errorf("%s: protocol %s does not match family %s", label, term.Protocol, term.Family)
	case len(c.termFamilies(term)) == 0:
		report.errorf("%s: matches nothing, the sources, destinations, family and protocol have no address family in common", label)
	}
}

func (c *Config) Check() *Report {
	report := &Report{}

	for _, term := range c.ControlPlane.Terms {
		c.checkTerm(report, fmt.Sprintf("firewall control-plane term %d", term.Sequence), term)
	}

	for _, name := range c.FilterNames() {
		filter := c.Filters[name]
		for _, term := range filter.Terms {
			c.checkTerm(report, fmt.Sprintf("firewall filter %s term %d", name, term.Sequence), term)
		}
	}

	for _, name := range c.InterfaceNames() {
		binding := c.Interfaces[name]
		for _, direction := range []struct{ name, filter string }{{"input", binding.Input}, {"output", binding.Output}} {
			if direction.filter == "" {
				continue
			}
			filter := c.Filters[direction.filter]
			if filter == nil {
				report.errorf("firewall interface %s %s: filter %s is not defined", name, direction.name, direction.filter)
				continue
			}
			if len(filter.Terms) == 0 && filter.DefaultAction == "discard" {
				report.warnf("firewall interface %s %s: filter %s has no terms and drops every packet except IPv6 neighbor discovery", name, direction.name, direction.filter)
			}
		}
	}

	return report
}

var protocolNumbers = map[string]string{
	"icmp": "1", "igmp": "2", "tcp": "6", "udp": "17", "gre": "47", "esp": "50", "ah": "51",
	"icmpv6": "58", "ospf": "89", "pim": "103", "vrrp": "112", "sctp": "132",
}

func ProtocolNumber(protocol string) string {
	if number, known := protocolNumbers[protocol]; known {
		return number
	}
	return protocol
}

func addressText(addresses []string) string {
	if len(addresses) == 0 {
		return "any"
	}
	return strings.Join(addresses, ",")
}

func (c *Config) Match(term *Term) string {
	var parts []string
	if term.Family != "" {
		parts = append(parts, term.Family)
	}
	if term.Protocol != "" {
		parts = append(parts, term.Protocol)
	}

	sources := append(append([]string{}, term.Sources...), term.SourceLists...)
	destinations := append(append([]string{}, term.Destinations...), term.DestinationLists...)
	if len(sources) > 0 {
		parts = append(parts, "from "+addressText(sources))
	}
	if len(term.SourcePorts) > 0 {
		parts = append(parts, "sport "+strings.Join(term.SourcePorts, ","))
	}
	if len(destinations) > 0 {
		parts = append(parts, "to "+addressText(destinations))
	}
	if len(term.DestinationPorts) > 0 {
		parts = append(parts, "port "+strings.Join(term.DestinationPorts, ","))
	}
	if term.ICMPType != "" {
		parts = append(parts, "type "+term.ICMPType)
	}
	if term.ICMPCode != "" {
		parts = append(parts, "code "+term.ICMPCode)
	}
	if term.TCPFlags != "" {
		parts = append(parts, "flags "+term.TCPFlags)
	}
	if term.RateLimit != "" {
		parts = append(parts, term.RateLimit)
	}
	if len(parts) == 0 {
		return "any"
	}
	return strings.Join(parts, " ")
}

func sectionRank(tokens []string) (int, string) {
	switch tokens[2] {
	case "control-plane":
		if len(tokens) > 4 && tokens[3] == "term" {
			number, _ := strconv.Atoi(tokens[4])
			return 1, fmt.Sprintf("%05d", number)
		}
		return 0, ""
	case "prefix-list":
		return 2, tokens[3]
	case "filter":
		if len(tokens) > 5 && tokens[4] == "term" {
			number, _ := strconv.Atoi(tokens[5])
			return 3, fmt.Sprintf("%s %05d", tokens[3], number)
		}
		return 3, tokens[3]
	}
	return 4, tokens[3]
}

func Order(statements []string) []string {
	var ordered []string
	for _, statement := range statements {
		if routing.IsFirewallStatement(statement) {
			ordered = append(ordered, statement)
		}
	}

	sort.SliceStable(ordered, func(i, j int) bool {
		first, second := config.Tokenize(ordered[i]), config.Tokenize(ordered[j])
		rankI, keyI := sectionRank(first)
		rankJ, keyJ := sectionRank(second)
		if rankI != rankJ {
			return rankI < rankJ
		}
		return keyI < keyJ
	})
	return ordered
}
