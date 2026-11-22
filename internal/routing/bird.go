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
	"sort"
	"strconv"
	"strings"
)

var (
	tcpAORows       = rowsByPrefix("set protocols bgp <SCOPE> session tcp-ao key ")
	bfdTimerRows    = rowsByPrefix("set protocols bgp <SCOPE> session bfd-timers ")
	actionRows      = rowsByPrefix("set protocols bgp <SCOPE> export action-community ")
	passwordRow     = rowByCommand(`set protocols bgp <SCOPE> session password "<TEXT>"`)
	authRow         = rowByCommand("set protocols bgp <SCOPE> session authentication <none|md5|ao>")
	irrRow          = rowByCommand("set protocols bgp <SCOPE> import filter irr <enable|disable>")
	onlyReceiveRow  = rowByCommand("set protocols bgp <SCOPE> import only-receive <CIDR> [<MATCH>]")
	dontReceiveRow  = rowByCommand("set protocols bgp <SCOPE> import dont-receive <CIDR> [<MATCH>]")
	onlyAnnounceRow = rowByCommand("set protocols bgp <SCOPE> export only-announce <CIDR> [<MATCH>]")
	dontAnnounceRow = rowByCommand("set protocols bgp <SCOPE> export dont-announce <CIDR> [<MATCH>]")
	hookRows        = map[string]*Row{}
)

func init() {
	for _, row := range grammar.Rows {
		if isHook(row) {
			hookRows[row.Key] = row
		}
	}
}

func onOff(enabled bool, pair string) string {
	words := strings.Split(pair, "|")
	if enabled {
		return words[0]
	}
	return words[1]
}

func birdLine(row *Row, values []string) string {
	text := row.MapsTo

	if row.Type == "BOOL" {
		enabled := values[0] == "enable"
		for _, pair := range []string{"on|off", "yes|no"} {
			if strings.Contains(text, pair) {
				return strings.Replace(text, pair, onOff(enabled, pair), 1)
			}
		}
		if enabled {
			return text
		}
		return ""
	}

	if row.Type == "ENUM" {
		for _, set := range []string{"on|off|aware", "yes|no|aware", "yes|no|tx only"} {
			if strings.Contains(text, set) {
				words := strings.Split(set, "|")
				replacement := words[2]
				switch values[0] {
				case "enable":
					replacement = words[0]
				case "disable":
					replacement = words[1]
				}
				return strings.Replace(text, set, replacement, 1)
			}
		}
		if choices := pipeWord(text); choices != "" {
			return strings.Replace(text, choices, values[0], 1)
		}
	}

	return fillPlaceholders(text, values)
}

func pipeWord(text string) string {
	for _, word := range strings.Fields(text) {
		word = strings.TrimRight(word, ";")
		if strings.Contains(word, "|") && !strings.HasPrefix(word, "<") {
			return word
		}
	}
	return ""
}

func fillPlaceholders(text string, values []string) string {
	var builder strings.Builder
	used := 0
	for {
		start := strings.Index(text, "<")
		if start < 0 {
			builder.WriteString(text)
			break
		}
		end := strings.Index(text[start:], ">")
		if end < 0 || used >= len(values) {
			builder.WriteString(text)
			break
		}
		builder.WriteString(text[:start])
		builder.WriteString(plain(values[used]))
		used++
		text = text[start+end+1:]
	}
	return builder.String()
}

func lastValue(statements []*Statement) string {
	return statements[len(statements)-1].Values[0]
}

func (c *Config) sessionGlobal(peer string) string {
	var lines []string
	tcpAODone := false
	bfdDone := false

	for _, row := range grammar.Rows {
		if row.Level != "FLEX" || row.Key != "session-global (generated)" {
			continue
		}

		switch {
		case tcpAORows[row]:
			if !tcpAODone {
				tcpAODone = true
				lines = append(lines, c.tcpAOBlock(peer)...)
			}
			continue
		case bfdTimerRows[row]:
			if !bfdDone {
				bfdDone = true
				lines = append(lines, c.bfdTimerBlock(peer)...)
			}
			continue
		}

		source := c.EffectiveRow(peer, row)

		if row == authRow {
			switch {
			case len(source.Statements) > 0:
				lines = append(lines, birdLine(row, []string{lastValue(source.Statements)}))
			case len(c.EffectiveRow(peer, passwordRow).Statements) > 0:
				lines = append(lines, "authentication md5;")
			}
			continue
		}

		if len(source.Statements) == 0 {
			continue
		}

		switch row.Type {
		case "LIST<ENUM>":
			lines = append(lines, listOption(row, source.Statements))
		case "INT INT":
			lines = append(lines, fillPlaceholders(row.MapsTo, source.Statements[len(source.Statements)-1].Values))
		default:
			if line := birdLine(row, []string{lastValue(source.Statements)}); line != "" {
				lines = append(lines, line)
			}
		}
	}

	return joinWithHook(lines, c.effectiveHook(peer, "session-global"))
}

func listOption(row *Row, statements []*Statement) string {
	var items []string
	for _, statement := range statements {
		items = append(items, statement.Values[0])
	}

	if strings.HasPrefix(row.MapsTo, "debug") {
		for _, item := range items {
			if item == "all" || item == "off" {
				return "debug " + item + ";"
			}
		}
		return "debug { " + strings.Join(items, ", ") + " };"
	}

	for _, item := range items {
		if item == "all" {
			return "disable after cease on;"
		}
	}
	var reasons []string
	for _, item := range items {
		reasons = append(reasons, strings.ReplaceAll(item, "-", " "))
	}
	return "disable after cease { " + strings.Join(reasons, ", ") + " };"
}

func (c *Config) tcpAOBlock(peer string) []string {
	source := c.Effective(peer, tcpAORows)
	if len(source.Statements) == 0 {
		return nil
	}

	var order []string
	attributes := map[string]map[string]string{}
	for _, statement := range source.Statements {
		id := statement.Params[len(statement.Params)-1]
		if attributes[id] == nil {
			attributes[id] = map[string]string{}
			order = append(order, id)
		}
		words := strings.Fields(statement.Leaf.Row.Command)
		attributes[id][words[len(words)-2]] = statement.Values[0]
	}

	lines := []string{"keys {"}
	for _, id := range order {
		values := attributes[id]
		var parts []string
		_, sendSet := values["send-id"]
		_, recvSet := values["recv-id"]
		if !sendSet && !recvSet {
			parts = append(parts, "id "+id+";")
		} else {
			parts = append(parts, "send id "+valueOr(values["send-id"], id)+";", "recv id "+valueOr(values["recv-id"], id)+";")
		}
		if secret, found := values["secret"]; found {
			parts = append(parts, "secret "+secret+";")
		}
		if algorithm, found := values["algorithm"]; found {
			parts = append(parts, "algorithm "+strings.ReplaceAll(algorithm, "-", " ")+";")
		}
		if values["preferred"] == "enable" {
			parts = append(parts, "preferred;")
		}
		if values["deprecated"] == "enable" {
			parts = append(parts, "deprecated;")
		}
		lines = append(lines, "  key { "+strings.Join(parts, " ")+" };")
	}
	return append(lines, "};")
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func (c *Config) bfdTimerBlock(peer string) []string {
	var parts []string
	for _, row := range grammar.Rows {
		if !bfdTimerRows[row] {
			continue
		}
		source := c.EffectiveRow(peer, row)
		if len(source.Statements) == 0 {
			continue
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(row.MapsTo, "bfd { "), " };")
		if line := birdLine(&Row{MapsTo: inner, Type: row.Type}, []string{lastValue(source.Statements)}); line != "" {
			parts = append(parts, line)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return []string{"bfd { " + strings.Join(parts, " ") + " };"}
}

func (c *Config) effectiveHook(peer, key string) string {
	source := c.EffectiveRow(peer, hookRows[key])
	if len(source.Statements) == 0 {
		return ""
	}
	return plain(lastValue(source.Statements))
}

func joinWithHook(lines []string, hook string) string {
	if hook != "" {
		lines = append(lines, strings.TrimRight(hook, "\n"))
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

type prefixEntry struct {
	cidr  netip.Prefix
	match []string
}

func prefixEntries(statements []*Statement) []prefixEntry {
	var entries []prefixEntry
	for _, statement := range statements {
		cidr, _ := netip.ParsePrefix(statement.Values[0])
		entries = append(entries, prefixEntry{cidr: cidr, match: statement.Match})
	}
	return entries
}

func (e prefixEntry) pattern() string {
	bits, maxBits := e.cidr.Bits(), e.cidr.Addr().BitLen()
	base := e.cidr.String()

	switch e.match[0] {
	case "orlonger":
		return base + "+"
	case "longer":
		return fmt.Sprintf("%s{%d,%d}", base, bits+1, maxBits)
	case "upto":
		return fmt.Sprintf("%s{%d,%s}", base, bits, strings.TrimPrefix(e.match[1], "/"))
	case "prefix-length-range":
		low, high := lengthBounds(e.match[1])
		return fmt.Sprintf("%s{%d,%d}", base, low, high)
	}
	return base
}

func familyPatterns(entries []prefixEntry, v4 bool) []string {
	var patterns []string
	for _, entry := range entries {
		if entry.cidr.Addr().Is4() == v4 {
			patterns = append(patterns, entry.pattern())
		}
	}
	return patterns
}

func netType(v4 bool) string {
	if v4 {
		return "NET_IP4"
	}
	return "NET_IP6"
}

func denyLines(entries []prefixEntry, action string) []string {
	var lines []string
	for _, v4 := range []bool{true, false} {
		if patterns := familyPatterns(entries, v4); len(patterns) > 0 {
			lines = append(lines, fmt.Sprintf("if net.type = %s && net ~ [ %s ] then %s;",
				netType(v4), strings.Join(patterns, ", "), action))
		}
	}
	return lines
}

func allowLines(entries []prefixEntry, action string) []string {
	if len(entries) == 0 {
		return nil
	}
	var lines []string
	for _, v4 := range []bool{true, false} {
		if patterns := familyPatterns(entries, v4); len(patterns) > 0 {
			lines = append(lines, fmt.Sprintf("if net.type = %s && !(net ~ [ %s ]) then %s;",
				netType(v4), strings.Join(patterns, ", "), action))
		} else {
			lines = append(lines, fmt.Sprintf("if net.type = %s then %s;", netType(v4), action))
		}
	}
	return lines
}

func (c *Config) irrEnabled(peer string) bool {
	source := c.EffectiveRow(peer, irrRow)
	return len(source.Statements) > 0 && lastValue(source.Statements) == "enable"
}

func (c *Config) irrPrefixes(peer string) []string {
	if !c.irrEnabled(peer) {
		return nil
	}
	var prefixes []string
	for _, entry := range prefixEntries(c.EffectiveRow(peer, onlyReceiveRow).Statements) {
		prefixes = append(prefixes, entry.cidr.String())
	}
	return prefixes
}

func (c *Config) preImportFilter(peer string) string {
	lines := denyLines(prefixEntries(c.EffectiveRow(peer, dontReceiveRow).Statements), `_reject("dont-receive")`)
	if !c.irrEnabled(peer) {
		lines = append(lines, allowLines(prefixEntries(c.EffectiveRow(peer, onlyReceiveRow).Statements), `_reject("only-receive")`)...)
	}
	return joinWithHook(lines, c.effectiveHook(peer, "pre-import-filter"))
}

func (c *Config) preExport(peer string) string {
	lines := denyLines(prefixEntries(c.EffectiveRow(peer, dontAnnounceRow).Statements), "reject")
	lines = append(lines, allowLines(prefixEntries(c.EffectiveRow(peer, onlyAnnounceRow).Statements), "reject")...)
	lines = append(lines, c.actionCommunityLines(peer)...)
	return joinWithHook(lines, c.effectiveHook(peer, "pre-export"))
}

func (c *Config) communityTerm(community, peer string) (string, bool) {
	parts := strings.Split(community, ":")
	for index, part := range parts {
		switch part {
		case "local-as":
			parts[index] = "ASN"
		case "peer-as":
			parts[index] = c.RemoteAS(peer)
		}
	}
	return "(" + strings.Join(parts, ", ") + ")", len(parts) == 3
}

func (c *Config) actionCommunityLines(peer string) []string {
	source := c.Effective(peer, actionRows)
	var rejects, prepends, additions []string

	for _, statement := range source.Statements {
		trigger, large := c.communityTerm(statement.Params[len(statement.Params)-1], peer)
		attribute := "bgp_community"
		if large {
			attribute = "bgp_large_community"
		}
		condition := fmt.Sprintf("if %s ~ %s then", trigger, attribute)

		words := strings.Fields(statement.Leaf.Row.Command)
		switch words[len(words)-1] {
		case "reject":
			rejects = append(rejects, condition+" reject;")
		case "<1-10>":
			count, _ := strconv.Atoi(statement.Values[0])
			if count == 1 {
				prepends = append(prepends, condition+" bgp_path.prepend(ASN);")
			} else {
				prepends = append(prepends, condition+" { "+strings.Repeat("bgp_path.prepend(ASN); ", count)+"}")
			}
		default:
			target, targetLarge := c.communityTerm(statement.Values[0], peer)
			method := "bgp_community.add"
			if targetLarge {
				method = "bgp_large_community.add"
			}
			additions = append(additions, fmt.Sprintf("%s %s(%s);", condition, method, target))
		}
	}

	return append(append(rejects, prepends...), additions...)
}

func (c *Config) globalConfig() string {
	var blocks []string

	if c.Hostname != "" {
		blocks = append(blocks, fmt.Sprintf("hostname %s;", Quote(c.Hostname)))
	}

	blocks = append(blocks, c.staticProtocols()...)

	if c.needsBFD() {
		blocks = append(blocks, c.bfdProtocol())
	}

	blocks = append(blocks, c.mrtProtocols()...)

	if raw, found := c.GlobalValue(`set routing-options raw-config "<BIRD>"`); found {
		blocks = append(blocks, strings.TrimRight(plain(raw), "\n"))
	}

	if len(blocks) == 0 {
		return ""
	}
	return strings.Join(blocks, "\n") + "\n"
}

type staticRoute struct {
	prefix     netip.Prefix
	statements []*Statement
}

func (c *Config) staticRoutes() []*staticRoute {
	var routes []*staticRoute
	index := map[string]*staticRoute{}

	for _, statement := range c.Statements {
		if !strings.HasPrefix(statement.Leaf.Row.Command, "set routing-options static route ") {
			continue
		}
		key := statement.Params[0]
		route, found := index[key]
		if !found {
			prefix, _ := netip.ParsePrefix(key)
			route = &staticRoute{prefix: prefix}
			index[key] = route
			routes = append(routes, route)
		}
		route.statements = append(route.statements, statement)
	}

	return routes
}

func lastWord(statement *Statement, depth int) string {
	words := strings.Fields(statement.Leaf.Row.Command)
	return words[len(words)-depth]
}

func (r *staticRoute) line() string {
	var gateways []string
	attributes := map[string][]string{}
	var destination string

	type hop struct {
		address string
		options map[string]string
	}
	var hops []*hop
	hopIndex := map[string]*hop{}

	for _, statement := range r.statements {
		command := statement.Leaf.Row.Command
		switch {
		case strings.HasSuffix(command, "next-hop <IP>"):
			address := statement.Values[0]
			if hopIndex[address] == nil {
				hopIndex[address] = &hop{address: address, options: map[string]string{}}
				hops = append(hops, hopIndex[address])
			}
		case strings.Contains(command, " next-hop <IP> "):
			address := statement.Params[1]
			if hopIndex[address] == nil {
				hopIndex[address] = &hop{address: address, options: map[string]string{}}
				hops = append(hops, hopIndex[address])
			}
			hopIndex[address].options[lastWord(statement, 2)] = statement.Values[0]
		case strings.HasSuffix(command, " interface <IFNAME>"):
			destination = fmt.Sprintf("via %s", Quote(statement.Values[0]))
		case strings.HasSuffix(command, " recursive <IP>"):
			destination = "recursive " + statement.Values[0]
		case strings.Contains(command, " type <"):
			destination = statement.Values[0]
		case strings.Contains(command, " preference <"):
			attributes["preference"] = []string{statement.Values[0]}
		case strings.Contains(command, " bgp-community <"):
			attributes["community"] = append(attributes["community"], statement.Values[0])
		}
	}

	for _, gateway := range hops {
		part := "via " + gateway.address
		if weight := gateway.options["weight"]; weight != "" {
			part += " weight " + weight
		}
		if gateway.options["bfd"] == "enable" {
			part += " bfd"
		}
		if device := gateway.options["interface"]; device != "" {
			part += " dev " + Quote(device)
		}
		if gateway.options["onlink"] == "enable" {
			part += " onlink"
		}
		gateways = append(gateways, part)
	}
	if len(gateways) > 0 {
		destination = strings.Join(gateways, " ")
	}

	line := "route " + r.prefix.String() + " " + destination

	var filters []string
	if preference := attributes["preference"]; len(preference) > 0 {
		filters = append(filters, "preference = "+preference[0]+";")
	}
	for _, community := range attributes["community"] {
		parts := strings.Split(community, ":")
		if len(parts) == 3 {
			filters = append(filters, "bgp_large_community.add(("+strings.Join(parts, ",")+"));")
		} else {
			filters = append(filters, "bgp_community.add(("+strings.Join(parts, ",")+"));")
		}
	}
	if len(filters) > 0 {
		line += " { " + strings.Join(filters, " ") + " }"
	}

	return line + ";"
}

func (c *Config) staticProtocols() []string {
	routes := c.staticRoutes()
	checkLink, checked := c.GlobalValue("set routing-options static check-link <enable|disable>")

	var blocks []string
	for _, family := range []struct {
		v4      bool
		name    string
		channel string
	}{{true, "floofos_static4", "ipv4"}, {false, "floofos_static6", "ipv6"}} {
		var lines []string
		for _, route := range routes {
			if route.prefix.Addr().Is4() == family.v4 {
				lines = append(lines, "  "+route.line())
			}
		}
		if len(lines) == 0 {
			continue
		}

		block := []string{"protocol static " + family.name + " {", "  " + family.channel + ";"}
		if checked {
			block = append(block, "  check link "+onOff(checkLink == "enable", "yes|no")+";")
		}
		block = append(block, lines...)
		block = append(block, "}")
		blocks = append(blocks, strings.Join(block, "\n"))
	}

	return blocks
}

func (c *Config) needsBFD() bool {
	for _, statement := range c.Statements {
		command := statement.Leaf.Row.Command
		switch {
		case strings.HasPrefix(command, "set protocols bfd "):
			return true
		case bfdTimerRows[statement.Leaf.Row]:
			return true
		case strings.HasSuffix(command, " bfd <enable|disable>") && statement.Values[0] == "enable":
			return true
		}
	}
	return false
}

func (c *Config) bfdProtocol() string {
	lines := []string{"protocol bfd floofos_bfd {"}

	family, _ := c.GlobalValue("set protocols bfd accept-family <all|ipv4|ipv6>")
	kind, _ := c.GlobalValue("set protocols bfd accept-type <all|direct|multihop>")
	var accept []string
	if family != "" && family != "all" {
		accept = append(accept, family)
	}
	if kind != "" && kind != "all" {
		accept = append(accept, kind)
	}
	if len(accept) > 0 {
		lines = append(lines, "  accept "+strings.Join(accept, " ")+";")
	}

	for _, command := range []string{
		"set protocols bfd strict-bind <enable|disable>",
		"set protocols bfd zero-udp6-checksum-rx <enable|disable>",
	} {
		if statements := c.Global(command); len(statements) > 0 {
			lines = append(lines, "  "+birdLine(statements[0].Leaf.Row, []string{lastValue(statements)}))
		}
	}

	var interfaces []string
	byInterface := map[string][]*Statement{}
	var multihop []*Statement
	type neighbor struct {
		address string
		options map[string]string
	}
	var neighbors []*neighbor
	neighborIndex := map[string]*neighbor{}

	for _, statement := range c.Statements {
		command := statement.Leaf.Row.Command
		switch {
		case strings.HasPrefix(command, "set protocols bfd interface "):
			name := statement.Params[0]
			if byInterface[name] == nil {
				interfaces = append(interfaces, name)
			}
			byInterface[name] = append(byInterface[name], statement)
		case strings.HasPrefix(command, "set protocols bfd multihop "):
			multihop = append(multihop, statement)
		case strings.HasPrefix(command, "set protocols bfd neighbor "):
			address := statement.Params[0]
			if neighborIndex[address] == nil {
				neighborIndex[address] = &neighbor{address: address, options: map[string]string{}}
				neighbors = append(neighbors, neighborIndex[address])
			}
			neighborIndex[address].options[lastWord(statement, 2)] = statement.Values[0]
		}
	}

	for _, name := range interfaces {
		lines = append(lines, "  interface "+Quote(name)+" {")
		lines = append(lines, bfdOptions(byInterface[name], "    ")...)
		lines = append(lines, "  };")
	}

	if len(multihop) > 0 {
		lines = append(lines, "  multihop {")
		lines = append(lines, bfdOptions(multihop, "    ")...)
		lines = append(lines, "  };")
	}

	for _, entry := range neighbors {
		line := "  neighbor " + entry.address
		if device := entry.options["interface"]; device != "" {
			line += " dev " + Quote(device)
		}
		if local := entry.options["local-address"]; local != "" {
			line += " local " + local
		}
		if value := entry.options["multihop"]; value != "" {
			line += " multihop " + onOff(value == "enable", "on|off")
		}
		lines = append(lines, line+";")
	}

	return strings.Join(append(lines, "}"), "\n")
}

func bfdOptions(statements []*Statement, indent string) []string {
	byRowIndex := map[int][]*Statement{}
	var indexes []int
	for _, statement := range statements {
		index := statement.Leaf.Row.Index
		if byRowIndex[index] == nil {
			indexes = append(indexes, index)
		}
		byRowIndex[index] = append(byRowIndex[index], statement)
	}
	sort.Ints(indexes)

	var lines []string
	for _, index := range indexes {
		group := byRowIndex[index]
		row := group[0].Leaf.Row
		value := lastValue(group)
		switch {
		case strings.Contains(row.Command, " key <KEY-ID> "):
			for _, statement := range group {
				lines = append(lines, fmt.Sprintf("%spassword %s { id %s; };", indent, statement.Values[0], statement.Params[len(statement.Params)-1]))
			}
		case strings.HasSuffix(row.Command, " authentication <METHOD>"):
			lines = append(lines, indent+"authentication "+strings.ReplaceAll(value, "-", " ")+";")
		default:
			inner := row.MapsTo
			if open := strings.Index(inner, "{ "); open >= 0 {
				inner = strings.TrimSuffix(inner[open+2:], " }")
			}
			if line := birdLine(&Row{MapsTo: inner, Type: row.Type}, []string{value}); line != "" {
				lines = append(lines, indent+line)
			}
		}
	}
	return lines
}

func (c *Config) mrtProtocols() []string {
	byName := map[string]map[string]string{}
	var names []string
	for _, statement := range c.Statements {
		if !strings.HasPrefix(statement.Leaf.Row.Command, "set routing-options mrt ") {
			continue
		}
		name := statement.Params[0]
		if byName[name] == nil {
			byName[name] = map[string]string{}
			names = append(names, name)
		}
		byName[name][lastWord(statement, 2)] = statement.Values[0]
	}
	sort.Strings(names)

	var blocks []string
	for _, name := range names {
		options := byName[name]
		lines := []string{
			"protocol mrt floofos_mrt_" + name + " {",
			"  table " + Quote(valueOr(options["table"], "master*")) + ";",
			"  filename " + Quote(valueOr(options["file"], "/var/log/bird/%N_%F_%T.mrt")) + ";",
			"  period " + valueOr(options["interval"], "300") + ";",
		}
		if options["bgp-only"] == "enable" {
			lines = append(lines, "  where source = RTS_BGP;")
		}
		if value := options["always-add-path"]; value != "" {
			lines = append(lines, "  always add path "+onOff(value == "enable", "yes|no")+";")
		}
		blocks = append(blocks, strings.Join(append(lines, "}"), "\n"))
	}
	return blocks
}
