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
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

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

func Sanitize(name string) string {
	var builder strings.Builder
	for _, char := range strings.ReplaceAll(strings.ToUpper(name), " ", "_") {
		if char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' {
			builder.WriteRune(char)
		}
	}
	output := builder.String()
	if output != "" && output[0] >= '0' && output[0] <= '9' {
		output = "PEER_" + output
	}
	return output
}

func row(command string) *Row {
	return rowByCommand(command)
}

func (c *Config) flag(peer, command string, fallback bool) bool {
	source := c.EffectiveRow(peer, row(command))
	if len(source.Statements) == 0 {
		return fallback
	}
	return lastValue(source.Statements) == "enable"
}

func (c *Config) value(peer, command string) (string, bool) {
	source := c.EffectiveRow(peer, row(command))
	if len(source.Statements) == 0 {
		return "", false
	}
	return lastValue(source.Statements), true
}

func (c *Config) globalFlag(command string, fallback bool) bool {
	value, found := c.GlobalValue(command)
	if !found {
		return fallback
	}
	return value == "enable"
}

func (c *Config) Check(interfaces []string) *Report {
	report := &Report{}
	if c.Empty() {
		return report
	}

	if _, found := c.GlobalValue("set routing-options router-id <IPv4>"); !found {
		report.errorf("routing-options router-id is required (set routing-options router-id <IPv4>)")
	}

	c.checkBGP(report)
	c.checkStatic(report)
	c.checkBFD(report)
	c.checkBMP(report)
	c.checkOSPF(report, interfaces)
	c.checkRawNames(report)

	return report
}

func (c *Config) checkBGP(report *Report) {
	asn, hasASN := c.GlobalValue("set protocols bgp asn <ASN>")
	if len(c.Peers) > 0 && !hasASN {
		report.errorf("protocols bgp asn is required when peers are configured")
	}

	sanitized := map[string]string{}
	for _, names := range [][]string{c.GroupNames(), c.PeerNames()} {
		for _, name := range names {
			clean := Sanitize(name)
			if clean == "" {
				report.errorf("name %q has no letter or digit left after sanitizing (BIRD protocol names use A-Z, 0-9 and _)", name)
				continue
			}
			if other, found := sanitized[clean]; found && other != name {
				report.errorf("names %q and %q both become %s in BIRD, rename one of them", other, name, clean)
			}
			sanitized[clean] = name
		}
	}

	rpkiEnabled := c.globalFlag("set protocols bgp rpki <enable|disable>", len(c.Peers) > 0)
	defaultRoute := c.globalFlag("set protocols bgp default-route <enable|disable>", false)
	keepFiltered := c.globalFlag("set protocols bgp keep-filtered <enable|disable>", false)

	for _, peer := range c.PeerNames() {
		label := "peer " + peer

		if c.RemoteAS(peer) == "" {
			report.errorf("%s: remote-as is required", label)
		}
		if len(byRow(c.Peers[peer], row("set protocols bgp peer <NAME> neighbor <IP>"))) == 0 {
			report.errorf("%s: at least one neighbor is required", label)
		}
		if group := c.PeerGroup(peer); group != "" {
			if _, found := c.Groups[group]; !found {
				report.errorf("%s: peer-group %s does not exist", label, group)
			}
		}

		if !rpkiEnabled && (c.flag(peer, "set protocols bgp <SCOPE> import filter rpki <enable|disable>", true) ||
			c.flag(peer, "set protocols bgp <SCOPE> import filter rpki-strict <enable|disable>", false)) {
			report.errorf("%s: import filter rpki needs protocols bgp rpki enable (or set import filter rpki disable)", label)
		}

		_, hasASSet := c.value(peer, "set protocols bgp <SCOPE> import as-set name <AS-SET>")
		if c.flag(peer, "set protocols bgp <SCOPE> import filter irr <enable|disable>", false) && !hasASSet {
			report.errorf("%s: import filter irr needs import as-set name", label)
		}
		if c.flag(peer, "set protocols bgp <SCOPE> import as-set auto-members <enable|disable>", false) && !hasASSet {
			report.errorf("%s: import as-set auto-members needs import as-set name", label)
		}
		members := c.EffectiveRow(peer, row("set protocols bgp <SCOPE> import as-set member <ASN>"))
		if c.flag(peer, "set protocols bgp <SCOPE> import filter as-set <enable|disable>", false) && len(members.Statements) == 0 &&
			!c.flag(peer, "set protocols bgp <SCOPE> import as-set auto-members <enable|disable>", false) {
			report.errorf("%s: import filter as-set needs import as-set member or import as-set auto-members enable", label)
		}

		if _, found := c.value(peer, "set protocols bgp <SCOPE> import default-local-pref <INT>"); found &&
			c.flag(peer, "set protocols bgp <SCOPE> optimizer optimize-inbound <enable|disable>", false) {
			report.errorf("%s: import default-local-pref cannot be combined with optimizer optimize-inbound", label)
		}

		if c.irrEnabled(peer) {
			for _, entry := range c.receiveEntries(peer) {
				if entry.match[0] != "exact" {
					report.errorf("%s: import only-receive %s %s needs import filter irr disable (with irr only exact prefixes can be added)",
						label, entry.cidr, strings.Join(entry.match, " "))
				}
			}
		}

		c.checkActionCommunities(report, peer, asn)

		if c.flag(peer, "set protocols bgp <SCOPE> export default-route <enable|disable>", false) && !defaultRoute {
			report.errorf("%s: export default-route needs protocols bgp default-route enable", label)
		}

		_, password := c.value(peer, `set protocols bgp <SCOPE> session password "<TEXT>"`)
		method, _ := c.value(peer, "set protocols bgp <SCOPE> session authentication <none|md5|ao>")
		switch method {
		case "md5":
			if !password {
				report.errorf("%s: session authentication md5 needs session password", label)
			}
		case "ao":
			if password {
				report.errorf("%s: session authentication ao cannot be combined with session password", label)
			}
			if !c.hasActiveTCPAOKey(peer) {
				report.errorf("%s: session authentication ao needs a session tcp-ao key that is not deprecated", label)
			}
		}
		c.checkTCPAOKeys(report, peer, label, method)

		hold := 240
		if value, found := c.value(peer, "set protocols bgp <SCOPE> session timers hold <SECONDS>"); found {
			hold, _ = strconv.Atoi(value)
		}
		if value, found := c.value(peer, "set protocols bgp <SCOPE> session timers send-hold <SECONDS>"); found {
			if sendHold, _ := strconv.Atoi(value); sendHold != 0 && sendHold < hold {
				report.errorf("%s: session timers send-hold must be 0 or at least the hold time (%d)", label, hold)
			}
		}

		if c.flag(peer, "set protocols bgp <SCOPE> role strict-mode <enable|disable>", false) {
			if _, found := c.value(peer, "set protocols bgp <SCOPE> role local <ROLE>"); !found {
				report.errorf("%s: role strict-mode needs role local", label)
			}
		}

		if c.flag(peer, "set protocols bgp <SCOPE> session multihop <enable|disable>", false) &&
			c.flag(peer, "set protocols bgp <SCOPE> session direct <enable|disable>", false) {
			report.errorf("%s: session multihop and session direct cannot both be enabled", label)
		}

		if c.flag(peer, "set protocols bgp <SCOPE> role confederation-member <enable|disable>", false) {
			if _, found := c.value(peer, "set protocols bgp <SCOPE> role confederation <INT>"); !found {
				report.errorf("%s: role confederation-member needs role confederation", label)
			}
		}

		if graceful, _ := c.value(peer, "set protocols bgp <SCOPE> capability graceful-restart <enable|disable|aware>"); graceful == "disable" {
			if longLived, found := c.value(peer, "set protocols bgp <SCOPE> capability long-lived-graceful-restart <enable|disable|aware>"); found && longLived != "disable" {
				report.errorf("%s: capability long-lived-graceful-restart %s needs capability graceful-restart enable or aware", label, longLived)
			}
		}

		c.checkSession(report, peer, label, asn)
		c.peerWarnings(report, peer, keepFiltered)
	}

	c.checkBlocklist(report)

	for _, command := range []string{
		"set protocols bgp bogon ipv4 <PREFIX-PATTERN>",
		"set protocols bgp bogon ipv6 <PREFIX-PATTERN>",
		"set protocols bgp bogon asn <ASN-RANGE>",
		"set protocols bgp transit-asn <ASN>",
	} {
		if len(c.Global(command)) > 0 {
			name := strings.TrimSuffix(strings.TrimPrefix(command, "set protocols bgp "), " "+lastPlaceholder(command))
			report.warnf("protocols bgp %s replaces the whole built-in Pathvector list", name)
		}
	}

	if defaultRoute {
		var sources []string
		if c.hasStaticDefault() {
			sources = append(sources, "a static route")
		}
		if len(c.ospfInstances()) > 0 {
			sources = append(sources, "OSPF")
		}
		if c.globalFlag("set protocols bgp accept-default <enable|disable>", false) {
			sources = append(sources, "BGP")
		}
		if len(sources) > 0 {
			report.warnf("protocols bgp default-route is enabled: its reject default route (preference 200) can take over the default from %s (it beats OSPF and BGP, and a static default of the same preference loses to it after a BIRD restart), disable it unless a peer needs export default-route", strings.Join(sources, ", "))
		}
	}
}

func (c *Config) hasStaticDefault() bool {
	for _, route := range c.staticRoutes() {
		if route.prefix.Bits() != 0 {
			continue
		}
		preference := 200
		for _, statement := range route.statements {
			if strings.Contains(statement.Leaf.Row.Command, " preference <") {
				preference, _ = strconv.Atoi(statement.Values[0])
			}
		}
		if preference <= 200 {
			return true
		}
	}
	return false
}

func privateASN(value string) bool {
	number, err := strconv.ParseUint(value, 10, 32)
	return err == nil && (number >= 64512 && number <= 65534 || number >= 4200000000 && number <= 4294967294)
}

func lastPlaceholder(command string) string {
	words := strings.Fields(command)
	return words[len(words)-1]
}

func (c *Config) hasActiveTCPAOKey(peer string) bool {
	keys := map[string]bool{}
	deprecated := map[string]bool{}
	for _, statement := range c.Effective(peer, tcpAORows).Statements {
		id := statement.Params[len(statement.Params)-1]
		keys[id] = true
		if strings.Contains(statement.Leaf.Row.Command, " deprecated ") && statement.Values[0] == "enable" {
			deprecated[id] = true
		}
	}
	for id := range keys {
		if !deprecated[id] {
			return true
		}
	}
	return false
}

func (c *Config) checkTCPAOKeys(report *Report, peer, label, method string) {
	statements := c.Effective(peer, tcpAORows).Statements
	if len(statements) == 0 {
		return
	}
	if method != "ao" {
		report.errorf("%s: session tcp-ao key needs session authentication ao", label)
	}

	var order []string
	keys := map[string]map[string]string{}
	for _, statement := range statements {
		id := statement.Params[len(statement.Params)-1]
		if keys[id] == nil {
			keys[id] = map[string]string{}
			order = append(order, id)
		}
		keys[id][lastWord(statement, 2)] = statement.Values[0]
	}

	sendIDs, recvIDs := map[string]string{}, map[string]string{}
	for _, id := range order {
		options := keys[id]
		if _, found := options["secret"]; !found {
			report.errorf("%s: session tcp-ao key %s needs a secret", label, id)
		}
		if options["preferred"] == "enable" && options["deprecated"] == "enable" {
			report.errorf("%s: session tcp-ao key %s cannot be both preferred and deprecated", label, id)
		}
		for _, used := range []struct {
			name string
			ids  map[string]string
		}{{"send-id", sendIDs}, {"recv-id", recvIDs}} {
			value := valueOr(options[used.name], id)
			if other, found := used.ids[value]; found {
				report.errorf("%s: session tcp-ao keys %s and %s use the same %s %s", label, other, id, used.name, value)
			}
			used.ids[value] = id
		}
	}
}

func (c *Config) checkSession(report *Report, peer, label, asn string) {
	localAS := asn
	if value, found := c.value(peer, "set protocols bgp <SCOPE> session local-as <ASN>"); found {
		localAS = value
	}
	remoteAS := c.RemoteAS(peer)
	if localAS == "" || remoteAS == "" {
		return
	}
	internal := localAS == remoteAS

	if internal && c.flag(peer, "set protocols bgp <SCOPE> role route-server-client <enable|disable>", false) {
		report.errorf("%s: role route-server-client is for eBGP peers, remote-as %s is the local AS", label, remoteAS)
	}
	if !internal && c.flag(peer, "set protocols bgp <SCOPE> role route-reflector-client <enable|disable>", false) {
		report.errorf("%s: role route-reflector-client is for iBGP peers, remote-as %s is not the local AS %s", label, remoteAS, localAS)
	}
	if _, found := c.value(peer, "set protocols bgp <SCOPE> role local <ROLE>"); found && internal {
		report.errorf("%s: role local cannot be used on an iBGP peer", label)
	}

	if number, _ := strconv.ParseUint(remoteAS, 10, 64); number > 65535 &&
		(!c.flag(peer, "set protocols bgp <SCOPE> capability as4 <enable|disable>", true) ||
			!c.flag(peer, "set protocols bgp <SCOPE> capability advertise-capabilities <enable|disable>", true)) {
		report.errorf("%s: remote-as %s needs capability as4 and capability advertise-capabilities enabled", label, remoteAS)
	}

	multihop := internal && !c.flag(peer, "set protocols bgp <SCOPE> session direct <enable|disable>", false)
	hint := " (iBGP sessions are multihop unless session direct is enabled)"
	_, ttl := c.value(peer, "set protocols bgp <SCOPE> session multihop-ttl <1-255>")
	if ttl || c.flag(peer, "set protocols bgp <SCOPE> session multihop <enable|disable>", false) {
		multihop = true
		hint = ""
	}

	if multihop && c.flag(peer, "set protocols bgp <SCOPE> session check-link <enable|disable>", false) {
		report.errorf("%s: session check-link cannot be used on a multihop session%s", label, hint)
	}

	present := map[string]bool{}
	unbound := map[string]bool{}
	for _, statement := range byRow(c.Peers[peer], row("set protocols bgp peer <NAME> neighbor <IP>")) {
		address, _ := netip.ParseAddr(statement.Values[0])
		family := "ipv4"
		if address.Is6() {
			family = "ipv6"
		}
		present[family] = true
		if address.Zone() == "" {
			unbound[family] = true
		}
		if multihop && address.Is6() && address.IsLinkLocalUnicast() {
			report.errorf("%s: neighbor %s is link-local and cannot be used on a multihop session%s", label, statement.Values[0], hint)
		}
	}

	for _, local := range []struct{ family, placeholder string }{{"ipv4", "<IPv4>"}, {"ipv6", "<IPv6>"}} {
		if _, found := c.value(peer, "set protocols bgp <SCOPE> session local-address "+local.family+" "+local.placeholder); found {
			continue
		}
		if present[local.family] && multihop && c.flag(peer, "set protocols bgp <SCOPE> session bfd <enable|disable>", false) {
			report.errorf("%s: session bfd on a multihop session needs session local-address %s%s", label, local.family, hint)
		}
		if unbound[local.family] && c.flag(peer, "set protocols bgp <SCOPE> session strict-bind <enable|disable>", false) {
			report.errorf("%s: session strict-bind needs session local-address %s", label, local.family)
		}
	}
}

func (c *Config) checkActionCommunities(report *Report, peer, asn string) {
	source := c.Effective(peer, actionRows)
	rejected := map[string]bool{}
	actions := map[string]bool{}

	for _, statement := range source.Statements {
		trigger := statement.Params[len(statement.Params)-1]
		communities := []string{trigger}
		if strings.HasSuffix(statement.Leaf.Row.Command, "add-community <COMMUNITY>") {
			communities = append(communities, statement.Values[0])
		}

		for _, community := range communities {
			parts := strings.Split(community, ":")
			if len(parts) != 2 {
				continue
			}
			for _, part := range parts {
				value := part
				switch part {
				case "local-as":
					value = asn
				case "peer-as":
					value = c.RemoteAS(peer)
				}
				if number, err := strconv.ParseUint(value, 10, 64); err == nil && number > 65535 {
					report.errorf("peer %s: export action-community %s becomes %s, too large for a standard community, use a large one (a:b:c)",
						peer, community, strings.ReplaceAll(strings.ReplaceAll(community, "local-as", asn), "peer-as", c.RemoteAS(peer)))
				}
			}
		}

		if strings.HasSuffix(statement.Leaf.Row.Command, " reject") {
			rejected[trigger] = true
		} else {
			actions[trigger] = true
		}
	}

	var both []string
	for trigger := range rejected {
		if actions[trigger] {
			both = append(both, trigger)
		}
	}
	sort.Strings(both)
	for _, trigger := range both {
		report.warnf("peer %s: export action-community %s has reject and another action, reject wins", peer, trigger)
	}
}

func (c *Config) peerWarnings(report *Report, peer string, keepFiltered bool) {
	group := c.PeerGroup(peer)
	if group != "" {
		for _, row := range grammar.Rows {
			perPrefix := strings.Contains(row.Command, "<CIDR> [<MATCH>] ")
			if row.Level != "FLEX" || !(strings.HasPrefix(row.Type, "LIST<") || strings.HasPrefix(row.Type, "MAP<") || perPrefix) || tcpAORows[row] || actionRows[row] {
				continue
			}
			if len(byRow(c.Peers[peer], row)) > 0 && len(byRow(c.Groups[group], row)) > 0 {
				report.warnf("peer %s %q replaces the list from peer-group %s", peer, flexName(row), group)
			}
		}
		for _, family := range []struct {
			rows map[*Row]bool
			name string
		}{{tcpAORows, "session tcp-ao key"}, {actionRows, "export action-community"}} {
			if len(byRows(c.Peers[peer], family.rows)) > 0 && len(byRows(c.Groups[group], family.rows)) > 0 {
				report.warnf("peer %s %q replaces the list from peer-group %s", peer, family.name, group)
			}
		}
	}

	for _, kind := range []string{"ipv4", "ipv6"} {
		if _, found := c.value(peer, "set protocols bgp <SCOPE> import receive-limit "+kind+" <INT>"); found && !keepFiltered {
			report.warnf("peer %s: import receive-limit %s has no effect without protocols bgp keep-filtered enable", peer, kind)
		}
	}

	v4, v6 := false, false
	for _, statement := range byRow(c.Peers[peer], row("set protocols bgp peer <NAME> neighbor <IP>")) {
		address, _ := netip.ParseAddr(statement.Values[0])
		if address.Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	dualStack := v4 && v6

	if dualStack {
		for _, option := range []string{"import next-hop <IP>", "export next-hop <IP>"} {
			if _, found := c.value(peer, "set protocols bgp <SCOPE> "+option); found {
				report.warnf("peer %s: %s applies to the IPv4 and the IPv6 neighbors", peer, strings.TrimSuffix(option, " <IP>"))
			}
		}
		for _, list := range []struct {
			row     *Row
			entries []prefixEntry
		}{{onlyReceiveRow, c.receiveEntries(peer)}, {onlyAnnounceRow, c.announceEntries(peer)}} {
			if len(list.entries) > 0 && (len(familyPatterns(list.entries, true)) == 0 || len(familyPatterns(list.entries, false)) == 0) {
				report.warnf("peer %s: %s lists one address family only, every route of the other family is refused",
					peer, flexName(list.row))
			}
		}
	}

	if c.flag(peer, "set protocols bgp <SCOPE> export all <enable|disable>", false) &&
		len(c.announceEntries(peer)) > 0 {
		report.warnf("peer %s: export all with export only-announce re-announces listed prefixes learned from other peers (route leak risk), tagging customer routes with import community add and export match-community is safer", peer)
	}
}

func flexName(row *Row) string {
	words := strings.Fields(strings.TrimPrefix(row.Command, "set protocols bgp <SCOPE> "))
	var name []string
	for _, word := range words {
		if strings.HasPrefix(word, "<") || strings.HasPrefix(word, "[") || strings.HasPrefix(word, `"`) {
			continue
		}
		name = append(name, word)
	}
	return strings.Join(name, " ")
}

func (c *Config) checkBlocklist(report *Report) {
	v4, v6 := false, false
	for _, statement := range c.Global("set protocols bgp blocklist entry <VALUE>") {
		value := statement.Values[0]
		if prefix, err := netip.ParsePrefix(value); err == nil {
			v4 = v4 || prefix.Addr().Is4()
			v6 = v6 || prefix.Addr().Is6()
		} else if address, err := netip.ParseAddr(value); err == nil {
			v4 = v4 || address.Is4()
			v6 = v6 || address.Is6()
		}
	}
	if v4 && v6 {
		report.errorf("protocols bgp blocklist entry mixes IPv4 and IPv6 prefixes, Pathvector builds one prefix set (BIRD: Mixed IPv4/IPv6 prefixes in prefix set)")
	}
}

func (c *Config) checkStatic(report *Report) {
	for _, route := range c.staticRoutes() {
		kinds := map[string]bool{}
		hops := map[string]map[string]string{}

		for _, statement := range route.statements {
			command := statement.Leaf.Row.Command
			switch {
			case strings.HasSuffix(command, "next-hop <IP>"):
				kinds["next-hop"] = true
				if hops[statement.Values[0]] == nil {
					hops[statement.Values[0]] = map[string]string{}
				}
			case strings.Contains(command, " next-hop <IP> "):
				kinds["next-hop"] = true
				address := statement.Params[1]
				if hops[address] == nil {
					hops[address] = map[string]string{}
				}
				hops[address][lastWord(statement, 2)] = statement.Values[0]
			case strings.HasSuffix(command, " interface <IFNAME>"):
				kinds["interface"] = true
			case strings.HasSuffix(command, " recursive <IP>"):
				kinds["recursive"] = true
			case strings.Contains(command, " type <"):
				kinds["type"] = true
			}
		}

		switch len(kinds) {
		case 0:
			report.errorf("routing-options static route %s has no destination (next-hop, interface, recursive or type)", route.prefix)
		case 1:
		default:
			var names []string
			for name := range kinds {
				names = append(names, name)
			}
			sort.Strings(names)
			report.errorf("routing-options static route %s mixes %s, use one of them", route.prefix, strings.Join(names, " and "))
		}

		for address, options := range hops {
			if options["onlink"] == "enable" && options["interface"] == "" {
				report.errorf("routing-options static route %s next-hop %s: onlink needs next-hop interface", route.prefix, address)
			}
			if options["onlink"] == "enable" && options["bfd"] == "enable" {
				report.errorf("routing-options static route %s next-hop %s: onlink cannot be combined with bfd", route.prefix, address)
			}
		}
	}
}

func (c *Config) checkBFD(report *Report) {
	options := map[string]map[string]string{}
	for _, statement := range c.Statements {
		if !strings.HasPrefix(statement.Leaf.Row.Command, "set protocols bfd neighbor ") {
			continue
		}
		address := statement.Params[0]
		if options[address] == nil {
			options[address] = map[string]string{}
		}
		options[address][lastWord(statement, 2)] = statement.Values[0]
	}

	var addresses []string
	for address := range options {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)
	for _, address := range addresses {
		if options[address]["multihop"] == "enable" && options[address]["local-address"] == "" {
			report.errorf("protocols bfd neighbor %s: multihop needs local-address", address)
		}
		if options[address]["multihop"] == "enable" && options[address]["interface"] != "" {
			report.errorf("protocols bfd neighbor %s: interface cannot be combined with multihop", address)
		}
	}
}

func (c *Config) checkBMP(report *Report) {
	importTable := false
	for _, peer := range c.PeerNames() {
		importTable = importTable || c.flag(peer, importTableRow.Command, false)
	}

	for _, station := range c.BMPStations() {
		label := "routing-options bmp station " + station.Name
		address, hasAddress := station.Options["address"]
		if !hasAddress {
			report.errorf("%s: address is required (set %s address <IP>)", label, label)
		}
		if _, found := station.Options["port"]; !found {
			report.errorf("%s: port is required, BMP has no standard port (set %s port <PORT>)", label, label)
		}
		if local, found := station.Options["local-address"]; found && hasAddress {
			if netip.MustParseAddr(local).Is4() != netip.MustParseAddr(address).Is4() {
				report.errorf("%s: local-address %s and address %s are different address families", label, local, address)
			}
		}
		if station.Monitors("pre-policy") && !importTable {
			report.warnf("%s monitors pre-policy routes, but no BGP peer has import table enable: the station only gets post-policy routes and peer state", label)
		}
	}
}

func areaNumber(id string) uint64 {
	if address, err := netip.ParseAddr(id); err == nil {
		bytes := address.As4()
		return uint64(bytes[0])<<24 | uint64(bytes[1])<<16 | uint64(bytes[2])<<8 | uint64(bytes[3])
	}
	number, _ := strconv.ParseUint(id, 10, 64)
	return number
}

func (c *Config) checkOSPF(report *Report, interfaces []string) {
	present := map[string]bool{}
	for _, name := range interfaces {
		present[name] = true
	}

	defaultRoute := c.globalFlag("set protocols bgp default-route <enable|disable>", false)
	kernelLearn := c.globalFlag("set routing-options kernel learn <enable|disable>", false)

	for _, instance := range c.ospfInstances() {
		label := "protocols " + instance.family
		ipv4 := instance.family == "ospf"
		carried, wrongTable, rightTable := "IPv4", "master6", "master4"
		if !ipv4 {
			carried, wrongTable, rightTable = "IPv6", "master4", "master6"
		}

		if len(instance.areas) == 0 {
			report.errorf("%s: at least one area is required", label)
		}
		if table, _ := pickValue(instance.statements, "set protocols <OSPF> table <TABLE>"); table == wrongTable {
			report.errorf("%s: table %s holds the other address family, use an %s table such as %s", label, table, carried, rightTable)
		}
		if len(instance.areas) == 1 && len(instance.exportFilter()) > 0 {
			if kind, _ := pickValue(instance.areas[0].statements, "set protocols <OSPF> area <AREA-ID> type <normal|stub|nssa>"); kind == "stub" {
				report.errorf("%s: exporting routes (redistribute or hook export) needs a normal or nssa area, the only area %s is stub", label, instance.areas[0].id)
			}
		}

		rfc5838 := instance.family == "ospfv3"
		if value, found := pickValue(instance.statements, "set protocols ospfv3 rfc5838 <enable|disable>"); found {
			rfc5838 = value == "enable"
		}
		protocolInstanceID, _ := pickValue(instance.statements, "set protocols <OSPF> instance-id <0-255>")

		if limit, found := pickValue(instance.statements, "set protocols <OSPF> ecmp-limit <INT>"); found {
			if value, set := pickValue(instance.statements, "set protocols <OSPF> ecmp <enable|disable>"); !set || value != "enable" {
				report.errorf("%s: ecmp-limit %s needs ecmp enable", label, limit)
			}
		}

		for _, source := range []string{"bgp", "default-route", "kernel"} {
			enabled := false
			for _, statement := range instance.statements {
				if statement.Tokens[2] == "redistribute" && statement.Tokens[3] == source && len(statement.Tokens) == 5 && statement.Tokens[4] == "enable" {
					enabled = true
				}
			}
			if !enabled {
				continue
			}
			switch source {
			case "bgp":
				if len(pickRows(instance.statements, "set protocols <OSPF> redistribute bgp match-community <COMMUNITY>")) == 0 {
					report.warnf("%s: redistribute bgp without match-community puts every BGP route into OSPF", label)
				}
			case "default-route":
				if !defaultRoute {
					report.errorf("%s: redistribute default-route needs protocols bgp default-route enable", label)
				}
			case "kernel":
				if !kernelLearn {
					report.warnf("%s: redistribute kernel has nothing to export without routing-options kernel learn enable", label)
				}
			}
		}

		typeOne := map[string]bool{}
		metric := map[string]bool{}
		for _, statement := range instance.statements {
			tokens := statement.Tokens
			if len(tokens) < 6 || tokens[2] != "redistribute" {
				continue
			}
			switch tokens[4] {
			case "metric-type":
				typeOne[tokens[3]] = tokens[5] == "1"
			case "metric":
				metric[tokens[3]] = true
			}
		}
		for _, source := range []string{"default-route", "static", "connected", "kernel", "bgp"} {
			if typeOne[source] && !metric[source] {
				report.errorf("%s: redistribute %s metric-type 1 needs redistribute %s metric", label, source, source)
			}
		}

		numbers := map[uint64]string{}
		seen := map[string]string{}
		for _, area := range instance.areas {
			if other, found := numbers[areaNumber(area.id)]; found && other != area.id {
				report.errorf("%s: area %s and area %s are the same area, write it one way", label, other, area.id)
			}
			numbers[areaNumber(area.id)] = area.id

			kind, _ := pickValue(area.statements, "set protocols <OSPF> area <AREA-ID> type <normal|stub|nssa>")
			backbone := areaNumber(area.id) == 0
			where := label + " area " + area.id

			if backbone && (kind == "stub" || kind == "nssa") {
				report.errorf("%s: the backbone area cannot be %s", where, kind)
			}

			summary, _ := pickValue(area.statements, "set protocols <OSPF> area <AREA-ID> summary <enable|disable>")
			if summary == "enable" && kind != "stub" && kind != "nssa" {
				report.errorf("%s: summary is only for type stub or nssa", where)
			}
			defaultNSSA, _ := pickValue(area.statements, "set protocols <OSPF> area <AREA-ID> default-nssa <enable|disable>")
			if defaultNSSA == "enable" && (kind != "nssa" || summary != "enable") {
				report.errorf("%s: default-nssa needs type nssa and summary enable", where)
			}
			if _, found := pickValue(area.statements, "set protocols <OSPF> area <AREA-ID> default-cost2 <INT>"); found &&
				(kind != "nssa" || defaultNSSA != "enable") {
				report.errorf("%s: default-cost2 needs type nssa and default-nssa enable", where)
			}
			if kind != "nssa" {
				for _, command := range []string{
					"set protocols <OSPF> area <AREA-ID> translator <enable|disable>",
					"set protocols <OSPF> area <AREA-ID> translator-stability <SECONDS>",
				} {
					if len(pickRows(area.statements, command)) > 0 {
						report.errorf("%s: %s is only for type nssa", where, strings.Fields(command)[5])
					}
				}
				if len(area.collect("nssa-range")) > 0 {
					report.errorf("%s: nssa-range is only for type nssa", where)
				}
			}
			for _, network := range area.collect("nssa-range") {
				if network.options["hidden"] == "enable" && network.options["tag"] != "" {
					report.errorf("%s: nssa-range %s cannot be both hidden and tagged", where, network.prefix)
				}
			}
			for _, keyword := range []string{"range", "nssa-range", "stubnet"} {
				for _, network := range area.collect(keyword) {
					if prefix, err := netip.ParsePrefix(network.prefix); err == nil && prefix.Addr().Is4() != ipv4 {
						report.errorf("%s: %s %s is not an %s prefix, %s carries %s only", where, keyword, network.prefix, carried, label, carried)
					}
				}
			}

			for _, link := range area.links {
				linkLabel := fmt.Sprintf("%s %s %s", where, link.kind, link.name)

				if link.kind == "virtual-link" {
					if backbone {
						report.errorf("%s: a virtual link cannot be configured in the backbone area", linkLabel)
					}
					if kind == "stub" || kind == "nssa" {
						report.errorf("%s: the transit area of a virtual link must be type normal", linkLabel)
					}
					if len(instance.areas) < 2 {
						report.errorf("%s: a virtual link needs more than one area", linkLabel)
					}
				}

				if link.kind == "interface" {
					instanceID, _ := pickValue(link.statements, "set protocols <OSPF> area <AREA-ID> interface <IFNAME> instance-id <0-255>")
					if effectiveID, _ := strconv.Atoi(valueOr(instanceID, protocolInstanceID)); rfc5838 && effectiveID >= 32 && effectiveID < 128 {
						report.errorf("%s: instance-id %d is outside 0-31, the RFC 5838 range for IPv6 unicast (or set protocols ospfv3 rfc5838 disable)", linkLabel, effectiveID)
					}
					key := link.name + " " + instanceID
					if other, found := seen[key]; found && other != area.id {
						report.errorf("%s: interface %s is already in area %s", where, link.name, other)
					}
					seen[key] = area.id
					if len(present) > 0 && !strings.ContainsAny(link.name, "*?") && !present[link.name] {
						report.warnf("%s: interface %s does not exist in the dataplane namespace yet", where, link.name)
					}
				}

				c.checkLinkAuth(report, instance.family, linkLabel, link)
			}
		}
	}
}

func (c *Config) checkLinkAuth(report *Report, family, label string, link *ospfLink) {
	method := ""
	hello := 10
	hasKey := false
	var networkType string
	for _, statement := range link.statements {
		tokens := statement.Tokens
		if len(tokens) <= 6 {
			continue
		}
		switch tokens[6] {
		case "authentication":
			method = statement.Values[0]
		case "hello":
			hello, _ = strconv.Atoi(statement.Values[0])
		case "key":
			hasKey = true
			if family == "ospfv3" && lastWord(statement, 2) == "algorithm" && strings.HasPrefix(statement.Values[0], "keyed-") {
				report.errorf("%s: key %s algorithm %s is OSPFv2 only, OSPFv3 needs an hmac algorithm", label, tokens[7], statement.Values[0])
			}
		case "network":
			networkType = statement.Values[0]
		case "neighbor":
			address, _ := netip.ParseAddr(tokens[7])
			if family == "ospf" && !address.Is4() {
				report.errorf("%s: OSPFv2 neighbor %s must be an IPv4 address", label, tokens[7])
			}
			if family == "ospfv3" && (networkType == "non-broadcast" || networkType == "point-to-multipoint" || networkType == "") {
				if !address.IsLinkLocalUnicast() {
					report.errorf("%s: OSPFv3 neighbor %s must be link-local (fe80::/10)", label, tokens[7])
				}
			}
		}
	}

	if family == "ospfv3" && method == "simple" {
		report.errorf("%s: authentication simple is OSPFv2 only", label)
	}
	if hasKey && method != "cryptographic" {
		report.errorf("%s: key needs authentication cryptographic", label)
	}
	if method == "cryptographic" && hello < 5 {
		report.warnf("%s: hello %d is below 5 with cryptographic authentication", label, hello)
	}
}

var reservedNames = regexp.MustCompile(`^(floofos_.*|OSPF4|OSPF6|ASN|LOCALv4|LOCALv6|BOGONS_v4|BOGONS_v6|BOGON_ASNS|BLOCKLIST_PREFIXES|BLOCKLIST_ASNS|AS\d+_.*|rpki4|rpki6|static4|static6|default4|default6|null4|null6|device1|direct1|kernel1|kernel2|rpki1|set_blackhole|process_blackholes|_reject|reject_.*|honor_graceful_shutdown|force_rpki_strict|enforce_first_as|enforce_peer_nexthop|remove_private_asns|accept_local|.*_AS\d+_v[46])$`)

var definitions = regexp.MustCompile(`\b(?:protocol\s+[a-z]+|define|function|filter|template|roa[46]?\s+table|ipv[46]\s+table|table)\s+([A-Za-z_][A-Za-z0-9_]*)`)

func (c *Config) checkRawNames(report *Report) {
	for _, statement := range c.Statements {
		if statement.Leaf.Row.Type != "TEXT-BIRD" {
			continue
		}
		text := plain(statement.Values[0])
		for _, match := range definitions.FindAllStringSubmatch(text, -1) {
			if reservedNames.MatchString(match[1]) {
				report.errorf("%s: %s is a name used by FloofOS or Pathvector, choose another one", strings.Join(statement.Tokens[:len(statement.Tokens)-1], " "), match[1])
			}
		}
	}
}
