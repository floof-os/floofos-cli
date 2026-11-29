/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package routing

import (
	"fmt"
	"sort"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
)

var sectionHelp = map[string]string{
	"routing-options":                       "Routing options shared by all protocols",
	"routing-options kernel":                "Kernel routing table synchronisation",
	"routing-options kernel accept":         "BIRD protocols always exported to the kernel",
	"routing-options kernel reject":         "BIRD protocols never exported to the kernel",
	"routing-options kernel source-address": "Preferred source address of routes in the kernel",
	"routing-options bmp":                   "BGP Monitoring Protocol (BMP)",
	"routing-options bmp station":           "BMP monitoring station",
	"routing-options mrt":                   "MRT table dumps",
	"routing-options static":                "Static routes",
	"routing-options static route":          "Static route",

	"protocols":        "Routing protocols",
	"protocols bgp":    "BGP",
	"protocols bfd":    "BFD, shared by BGP, OSPF and static routes",
	"protocols ospf":   "OSPFv2 (IPv4)",
	"protocols ospfv3": "OSPFv3 (IPv6)",

	"protocols bgp aspa":                            "ASPA authorized providers",
	"protocols bgp aspa origin":                     "Origin ASN",
	"protocols bgp blocklist":                       "Blocklist used by import filter blocklist",
	"protocols bgp bogon":                           "Bogon lists",
	"protocols bgp community":                       "Communities of our own routes",
	"protocols bgp emergency":                       "Emergency switches for every peer",
	"protocols bgp export":                          "Export policy for every peer",
	"protocols bgp export community":                "Communities added to routes sent to every peer",
	"protocols bgp import":                          "Import policy for every peer",
	"protocols bgp import community":                "Communities added to routes received from every peer",
	"protocols bgp irr":                             "IRR (bgpq4) settings",
	"protocols bgp optimizer":                       "Pathvector optimizer",
	"protocols bgp peer":                            "BGP peer",
	"protocols bgp peer-group":                      "BGP peer group (settings shared by its peers)",
	"protocols bgp peeringdb":                       "PeeringDB settings",
	"protocols bgp rpki":                            "RPKI validation",
	"protocols bgp <SCOPE> capability":              "BGP capabilities",
	"protocols bgp <SCOPE> capability add-path":     "ADD-PATH capability",
	"protocols bgp <SCOPE> export":                  "Policy for routes sent to this peer",
	"protocols bgp <SCOPE> export action-community": "Actions triggered by communities on routes sent to this peer",
	"protocols bgp <SCOPE> export community":        "Communities added to routes sent to this peer",
	"protocols bgp <SCOPE> export limit":            "Export prefix limits",
	"protocols bgp <SCOPE> hook":                    "Raw BIRD snippets (Pathvector hooks)",
	"protocols bgp <SCOPE> import":                  "Policy for routes received from this peer",
	"protocols bgp <SCOPE> import as-set":           "IRR as-set filtering",
	"protocols bgp <SCOPE> import community":        "Community handling on routes received from this peer",
	"protocols bgp <SCOPE> import filter":           "Import security filters",
	"protocols bgp <SCOPE> import limit":            "Import prefix limits (after filtering)",
	"protocols bgp <SCOPE> import receive-limit":    "Receive prefix limits (filtered routes included)",
	"protocols bgp <SCOPE> optimizer":               "Optimizer settings of this peer",
	"protocols bgp <SCOPE> role":                    "BGP roles and route reflection",
	"protocols bgp <SCOPE> selection":               "Best path selection",
	"protocols bgp <SCOPE> session":                 "BGP session options (TCP and BGP)",
	"protocols bgp <SCOPE> session bfd-timers":      "Per-session BFD timers",
	"protocols bgp <SCOPE> session local-address":   "Local address of the session",
	"protocols bgp <SCOPE> session tcp-ao":          "TCP-AO authentication",
	"protocols bgp <SCOPE> session tcp-ao key":      "TCP-AO key",
	"protocols bgp <SCOPE> session timers":          "BGP session timers",

	"protocols bfd interface":       "BFD options per interface",
	"protocols bfd interface * key": "Authentication key",
	"protocols bfd multihop":        "BFD options for multihop sessions",
	"protocols bfd multihop key":    "Authentication key",
	"protocols bfd neighbor":        "Static BFD session",

	"protocols <OSPF> area":                      "OSPF area",
	"protocols <OSPF> area * interface":          "OSPF interface",
	"protocols <OSPF> area * interface * key":    "Cryptographic authentication key",
	"protocols <OSPF> area * virtual-link":       "OSPF virtual link",
	"protocols <OSPF> area * virtual-link * key": "Cryptographic authentication key",
	"protocols <OSPF> hook":                      "Raw BIRD statements",
	"protocols <OSPF> redistribute":              "Export routes from other sources into OSPF",

	"firewall":               "Control plane protection and transit filters",
	"firewall control-plane": "Traffic to the router itself (nftables in the dataplane namespace)",
	"firewall filter":        "Transit filter, applied to interfaces in VPP (acl-plugin)",
	"firewall interface":     "Filters applied to an interface",
	"firewall prefix-list":   "Addresses shared by terms",
	"firewall <TERMS> term":  "Term, evaluated in ascending order",
}

var placeholderHelp = map[string]string{
	"protocols bgp peer *":                                "Peer name",
	"protocols bgp peer-group *":                          "Peer group name",
	"routing-options bmp station *":                       "Station name (letters, digits and _)",
	"routing-options mrt *":                               "Dump name (letters, digits and _)",
	"routing-options static route *":                      "Destination prefix",
	"protocols bfd interface *":                           "Interface name or pattern",
	"protocols bfd neighbor *":                            "Neighbor address",
	"protocols bgp aspa origin *":                         "Origin ASN",
	"protocols bgp <SCOPE> export action-community *":     "Trigger community (a and b may be local-as or peer-as)",
	"protocols bgp <SCOPE> export prefix-community *":     "Exported prefix",
	"protocols bgp <SCOPE> import as-pref *":              "ASN anywhere in the AS path",
	"protocols bgp <SCOPE> import community-pref *":       "Community carried by the route",
	"protocols bgp <SCOPE> session tcp-ao key *":          "Key ID 0-255",
	"protocols bgp <SCOPE> session timers error-wait *":   "Minimum wait in seconds",
	"protocols <OSPF> area *":                             "Area ID: 0, 10 or 0.0.0.10",
	"protocols <OSPF> area * interface *":                 "Interface name or pattern",
	"protocols <OSPF> area * virtual-link *":              "Router ID of the far end",
	"protocols <OSPF> area * interface * key *":           "Key ID 0-255",
	"protocols <OSPF> area * virtual-link * key *":        "Key ID 0-255",
	"protocols bfd interface * key *":                     "Key ID 0-255",
	"protocols bfd multihop key *":                        "Key ID 0-255",
	"firewall <TERMS> term *":                             "Term number, terms are evaluated from low to high",
	"firewall filter *":                                   "Filter name",
	"firewall interface *":                                "VPP interface name",
	"firewall prefix-list *":                              "Prefix list name",
	"protocols <OSPF> area * interface * neighbor *":      "Neighbor address",
	"protocols bgp <SCOPE> import only-receive * upto *":  "Longest accepted prefix, e.g. /24",
	"protocols bgp <SCOPE> import dont-receive * upto *":  "Longest matched prefix, e.g. /24",
	"protocols bgp <SCOPE> export only-announce * upto *": "Longest announced prefix, e.g. /24",
	"protocols bgp <SCOPE> export dont-announce * upto *": "Longest matched prefix, e.g. /24",
}

func helpKey(pattern []string) string {
	words := append([]string{}, pattern...)
	if len(words) >= 4 && words[0] == "protocols" && words[1] == "bgp" &&
		(words[2] == "peer" || words[2] == "peer-group") && words[3] == "*" && len(words) > 4 {
		words = append([]string{"protocols", "bgp", "<SCOPE>"}, words[4:]...)
	}
	if len(words) >= 2 && words[0] == "protocols" && (words[1] == "ospf" || words[1] == "ospfv3") && len(words) > 2 {
		words[1] = "<OSPF>"
	}
	if len(words) >= 3 && words[0] == "firewall" && words[1] == "control-plane" && words[2] == "term" {
		words = append([]string{"firewall", "<TERMS>"}, words[2:]...)
	}
	if len(words) >= 4 && words[0] == "firewall" && words[1] == "filter" && words[3] == "term" {
		words = append([]string{"firewall", "<TERMS>"}, words[3:]...)
	}
	return strings.Join(words, " ")
}

func (n *Node) ownLeaf() *Leaf {
	current := n
	for current != nil {
		if current.Leaf != nil {
			return current.Leaf
		}
		var next *Node
		for _, child := range current.Children {
			if child.Token.Kind != Keyword {
				next = child
			}
		}
		current = next
	}
	return nil
}

var matchHelp = map[string]string{
	"exact":               "Only this prefix (default)",
	"orlonger":            "This prefix and every more specific prefix",
	"longer":              "Only more specific prefixes",
	"upto":                "This prefix and more specifics up to a length",
	"prefix-length-range": "More specifics with a length in a range",
	"/LEN":                "Longest prefix length, e.g. /24",
	"/MIN-/MAX":           "Prefix length range, e.g. /23-/24",
}

func (n *Node) isMatchSuffix() bool {
	return n.Leaf != nil && n.Leaf.Match && n.Token.Text != "CIDR" ||
		n.Token.Kind == Keyword && (n.Word == "upto" || n.Word == "prefix-length-range") && n.Parent != nil &&
			n.Parent.Leaf != nil && n.Parent.Leaf.Match
}

func (n *Node) Description() string {
	key := helpKey(n.Pattern())

	if n.isMatchSuffix() {
		return matchHelp[n.Token.Text]
	}

	if n.Token.Kind == Keyword {
		if text, found := sectionHelp[key]; found {
			return text
		}
		if leaf := n.ownLeaf(); leaf != nil {
			return leaf.Row.Description
		}
		return ""
	}

	if n.Leaf != nil {
		return n.Leaf.Row.Description
	}
	if text, found := placeholderHelp[key]; found {
		return text
	}
	if leaf := n.ownLeaf(); leaf != nil {
		return leaf.Row.Description
	}
	return ""
}

func helpLine(word, description string) string {
	if len(word) >= 40 {
		return fmt.Sprintf("  %s\n%s%s\n", word, strings.Repeat(" ", 42), description)
	}
	return strings.TrimRight(fmt.Sprintf("  %-40s%s", word, description), " ") + "\n"
}

func Help(statement string, existing []string) (string, error) {
	tokens := config.Tokenize(statement)
	if !IsGrammar(tokens) {
		return "", &Error{"not a routing or firewall statement"}
	}

	verb := tokens[0]
	node, canonical, err := walk(tokens[1:])
	if err != nil {
		return "", err
	}

	present := nextTokens(canonical, existing)
	var output strings.Builder

	if verb == "set" && node.Leaf != nil {
		output.WriteString(helpLine("<cr>", "Apply configuration"))
	}
	if verb == "delete" && len(canonical) > 0 {
		output.WriteString(helpLine("<cr>", "Delete configuration"))
	}

	var keywords []*Node
	for _, child := range node.offered() {
		if child.Token.Kind == Keyword && (verb == "set" || contains(present, child.Word)) {
			keywords = append(keywords, child)
		}
	}
	sort.Slice(keywords, func(i, j int) bool { return keywords[i].Word < keywords[j].Word })
	for _, child := range keywords {
		output.WriteString(helpLine(child.Word, child.Description()))
	}

	for _, child := range node.Children {
		switch child.Token.Kind {
		case Choice:
			for _, choice := range child.Token.Choices {
				if verb == "delete" && !contains(present, choice) {
					continue
				}
				output.WriteString(helpLine(choice, choiceHelp(child.Leaf, choice)))
			}
		case Param:
			if verb == "delete" && len(present) == 0 {
				continue
			}
			if choices, rest := enumChoices(child); len(choices) > 0 && verb == "set" {
				for _, choice := range choices {
					output.WriteString(helpLine(choice, choiceHelp(child.Leaf, choice)))
				}
				if rest != "" {
					output.WriteString(helpLine("<"+rest+">", child.Leaf.Row.Description))
				}
				continue
			}
			output.WriteString(helpLine(child.Token.Placeholder(), paramHelp(child)))
			for _, value := range present {
				output.WriteString("    " + value + "\n")
			}
			if verb == "set" {
				for _, name := range definedNames(child, existing) {
					if !contains(present, name) {
						output.WriteString("    " + name + "\n")
					}
				}
			}
		}
	}

	return output.String(), nil
}

func enumChoices(node *Node) ([]string, string) {
	if node.Leaf == nil || node.Token.Kind != Param {
		return nil, ""
	}

	switch node.Token.Text {
	case "REASON", "OPTION", "ROLE", "ACTION", "ALG", "TYPE", "METHOD", "SIZE", "IP-PROTOCOL":
	default:
		return nil, ""
	}

	var choices []string
	rest := ""
	for _, choice := range splitChoices(node.Leaf.Row.Values) {
		if rangePattern.MatchString(choice) {
			rest = choice
			continue
		}
		choices = append(choices, choice)
	}
	return choices, rest
}

var choiceText = map[string]string{
	"set routing-options bmp station <NAME> monitoring <pre-policy|post-policy> pre-policy":  "Routes as received, before import filters (needs import table)",
	"set routing-options bmp station <NAME> monitoring <pre-policy|post-policy> post-policy": "Routes accepted by the import filters",

	"set firewall control-plane default-action <accept|discard> accept":                                 "Let in everything that no term or system rule matches",
	"set firewall control-plane default-action <accept|discard> discard":                                "Log and drop everything that no term or system rule accepts",
	"set firewall control-plane term <1-65535> action <accept|discard|reject> accept":                   "Accept the packet",
	"set firewall control-plane term <1-65535> action <accept|discard|reject> discard":                  "Drop the packet silently",
	"set firewall control-plane term <1-65535> action <accept|discard|reject> reject":                   "Drop the packet and answer with a TCP reset or ICMP unreachable",
	"set firewall filter <NAME> default-action <accept|discard> accept":                                 "Forward packets that no term matches",
	"set firewall filter <NAME> default-action <accept|discard> discard":                                "Drop packets that no term matches",
	"set firewall filter <NAME> term <1-65535> action <accept|discard|accept-stateful> accept":          "Forward the packet",
	"set firewall filter <NAME> term <1-65535> action <accept|discard|accept-stateful> discard":         "Drop the packet",
	"set firewall filter <NAME> term <1-65535> action <accept|discard|accept-stateful> accept-stateful": "Forward the packet and let its return traffic in",
	"set firewall <TERMS> term <1-65535> family <ipv4|ipv6> ipv4":                                       "IPv4 only",
	"set firewall <TERMS> term <1-65535> family <ipv4|ipv6> ipv6":                                       "IPv6 only",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> tcp":                                    "TCP (6)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> udp":                                    "UDP (17)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> icmp":                                   "ICMP (1), IPv4",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> icmpv6":                                 "ICMPv6 (58), IPv6",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> gre":                                    "GRE (47)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> esp":                                    "IPsec ESP (50)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> ah":                                     "IPsec AH (51)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> ospf":                                   "OSPF (89)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> vrrp":                                   "VRRP (112)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> pim":                                    "PIM (103)",
	"set firewall <TERMS> term <1-65535> protocol <IP-PROTOCOL> sctp":                                   "SCTP (132)",
}

func choiceHelp(leaf *Leaf, choice string) string {
	if leaf == nil {
		return ""
	}

	defaultValue := strings.Fields(leaf.Row.Default + " -")[0]
	suffix := ""
	if defaultValue == choice {
		suffix = " (default)"
	}

	if leaf.IsBool() {
		if choice == "enable" {
			return "Turn on" + suffix
		}
		return "Turn off" + suffix
	}

	if text, found := choiceText[leaf.Row.Command+" "+choice]; found {
		return text + suffix
	}
	return leaf.Row.Description + suffix
}

func paramHelp(node *Node) string {
	description := node.Description()
	if node.Leaf == nil {
		return description
	}

	values := node.Leaf.Row.Values
	if values == "" || values == "-" || strings.Contains(values, "|") && node.Token.Kind == Choice {
		return description
	}
	if node.Leaf.Match && node.Token.Text == "CIDR" {
		return description
	}
	return description + " (" + values + ")"
}

func nextTokens(prefix []string, existing []string) []string {
	var found []string
	seen := map[string]bool{}

	for _, statement := range existing {
		tokens := config.Tokenize(statement)
		if len(tokens) < len(prefix)+2 || tokens[0] != "set" {
			continue
		}

		matched := true
		for index, token := range prefix {
			if tokens[index+1] != token {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}

		next := tokens[len(prefix)+1]
		if !seen[next] {
			seen[next] = true
			found = append(found, next)
		}
	}

	return found
}

func definedNames(node *Node, existing []string) []string {
	var section string
	switch node.Token.Text {
	case "FILTER":
		section = "filter"
	case "PREFIX-LIST":
		section = "prefix-list"
	default:
		return nil
	}
	return nextTokens([]string{"firewall", section}, existing)
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func Complete(words []string, existing []string, interfaces []string) []string {
	if len(words) < 2 {
		return nil
	}

	verb := words[0]
	partial := words[len(words)-1]

	node, canonical, err := walk(words[1 : len(words)-1])
	if err != nil {
		return nil
	}

	present := nextTokens(canonical, existing)
	seen := map[string]bool{}
	var candidates []string
	add := func(value string) {
		if strings.HasPrefix(value, partial) && !seen[value] {
			seen[value] = true
			candidates = append(candidates, value)
		}
	}

	for _, child := range node.offered() {
		switch child.Token.Kind {
		case Keyword:
			if verb == "set" || contains(present, child.Word) {
				add(child.Word)
			}
		case Choice:
			for _, choice := range child.Token.Choices {
				if verb == "set" || contains(present, choice) {
					add(choice)
				}
			}
		case Param:
			for _, value := range present {
				add(value)
			}
			if choices, _ := enumChoices(child); verb == "set" {
				for _, choice := range choices {
					add(choice)
				}
			}
			if verb == "set" && (child.Token.Text == "IFNAME" || child.Token.Text == "INTERFACE") {
				for _, name := range interfaces {
					add(name)
				}
			}
			for _, name := range definedNames(child, existing) {
				add(name)
			}
		}
	}

	sort.Strings(candidates)
	return candidates
}
