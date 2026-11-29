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
)

type ospfLink struct {
	kind       string
	name       string
	statements []*Statement
}

type ospfArea struct {
	id         string
	statements []*Statement
	links      []*ospfLink
}

type ospfInstance struct {
	family     string
	statements []*Statement
	areas      []*ospfArea
}

var protocolOrder = []string{
	`set protocols <OSPF> description "<TEXT>"`,
	"set protocols <OSPF> shutdown <enable|disable>",
	"set protocols <OSPF> debug <OPTION>",
	"set protocols <OSPF> router-id <IPv4>",
	"set protocols <OSPF> rfc1583compat <enable|disable>",
	"set protocols ospfv3 rfc5838 <enable|disable>",
	"set protocols <OSPF> instance-id <0-255>",
	"set protocols <OSPF> stub-router <enable|disable>",
	"set protocols <OSPF> tick <SECONDS>",
	"set protocols <OSPF> ecmp <enable|disable>",
	"set protocols <OSPF> merge-external <enable|disable>",
	"set protocols <OSPF> graceful-restart <enable|disable|aware>",
	"set protocols <OSPF> graceful-restart-time <SECONDS>",
	"set protocols <OSPF> vpn-pe <enable|disable>",
}

func (c *Config) ospfInstances() []*ospfInstance {
	var instances []*ospfInstance

	for _, family := range []string{"ospf", "ospfv3"} {
		instance := &ospfInstance{family: family}
		areaIndex := map[string]*ospfArea{}
		linkIndex := map[string]*ospfLink{}

		for _, statement := range c.Statements {
			if statement.Leaf.Family != family {
				continue
			}

			tokens := statement.Tokens
			if len(tokens) < 4 || tokens[2] != "area" {
				instance.statements = append(instance.statements, statement)
				continue
			}

			id := tokens[3]
			area := areaIndex[id]
			if area == nil {
				area = &ospfArea{id: id}
				areaIndex[id] = area
				instance.areas = append(instance.areas, area)
			}

			if statement.Leaf.Link == "" {
				area.statements = append(area.statements, statement)
				continue
			}

			key := id + " " + tokens[4] + " " + tokens[5]
			link := linkIndex[key]
			if link == nil {
				link = &ospfLink{kind: tokens[4], name: tokens[5]}
				linkIndex[key] = link
				area.links = append(area.links, link)
			}
			link.statements = append(link.statements, statement)
		}

		if len(instance.statements) > 0 || len(instance.areas) > 0 {
			instances = append(instances, instance)
		}
	}

	return instances
}

func (c *Config) OSPFInterfaces(family string) ([]string, bool) {
	for _, instance := range c.ospfInstances() {
		if instance.family != family {
			continue
		}
		var names []string
		for _, area := range instance.areas {
			for _, link := range area.links {
				if link.kind == "virtual-link" {
					return nil, true
				}
				names = append(names, link.name)
			}
		}
		return names, true
	}
	return nil, false
}

func commandOf(statement *Statement) string {
	return strings.Replace(strings.Replace(statement.Leaf.Row.Command, "set protocols ospf ", "set protocols <OSPF> ", 1),
		"set protocols ospfv3 ", "set protocols <OSPF> ", 1)
}

func pickRows(statements []*Statement, command string) []*Statement {
	var found []*Statement
	for _, statement := range statements {
		if commandOf(statement) == command || statement.Leaf.Row.Command == command {
			found = append(found, statement)
		}
	}
	return found
}

func pickValue(statements []*Statement, command string) (string, bool) {
	found := pickRows(statements, command)
	if len(found) == 0 {
		return "", false
	}
	return lastValue(found), true
}

func (c *Config) renderOSPF() string {
	var blocks []string
	for _, instance := range c.ospfInstances() {
		blocks = append(blocks, instance.render())
	}
	if len(blocks) == 0 {
		return ""
	}
	return strings.Join(blocks, "\n")
}

func (o *ospfInstance) render() string {
	version, name, channel := "v2", "OSPF4", "ipv4"
	if o.family == "ospfv3" {
		version, name, channel = "v3", "OSPF6", "ipv6"
	}

	lines := []string{fmt.Sprintf("protocol ospf %s %s {", version, name)}

	for _, command := range protocolOrder {
		statements := pickRows(o.statements, command)
		if len(statements) == 0 {
			continue
		}
		row := statements[0].Leaf.Row
		switch command {
		case "set protocols <OSPF> debug <OPTION>":
			lines = append(lines, "  "+listOption(row, statements))
		case "set protocols <OSPF> ecmp <enable|disable>":
			line := "ecmp " + onOff(lastValue(statements) == "enable", "yes|no")
			if limit, found := pickValue(o.statements, "set protocols <OSPF> ecmp-limit <INT>"); found {
				line += " limit " + limit
			}
			lines = append(lines, "  "+line+";")
		default:
			lines = append(lines, "  "+birdLine(row, []string{lastValue(statements)}))
		}
	}

	lines = append(lines, "  "+channel+" {")
	lines = append(lines, o.channel()...)
	lines = append(lines, "  };")

	for _, area := range o.areas {
		lines = append(lines, area.render(o.family)...)
	}

	if hook, found := pickValue(o.statements, `set protocols <OSPF> hook protocol "<BIRD>"`); found {
		for _, line := range strings.Split(strings.TrimRight(plain(hook), "\n"), "\n") {
			lines = append(lines, "  "+line)
		}
	}

	return strings.Join(append(lines, "}"), "\n") + "\n"
}

func (o *ospfInstance) channel() []string {
	var lines []string
	indent := "    "

	if table, found := pickValue(o.statements, "set protocols <OSPF> table <TABLE>"); found {
		lines = append(lines, indent+"table "+table+";")
	}
	if preference, found := pickValue(o.statements, "set protocols <OSPF> preference <0-65535>"); found {
		lines = append(lines, indent+"preference "+preference+";")
	}

	if hook, found := pickValue(o.statements, `set protocols <OSPF> hook import "<BIRD>"`); found {
		lines = append(lines, indent+"import filter {")
		lines = append(lines, indentLines(plain(hook), indent+"  ")...)
		lines = append(lines, indent+"  accept;", indent+"};")
	} else {
		mode, found := pickValue(o.statements, "set protocols <OSPF> import <all|none>")
		if !found {
			mode = "all"
		}
		lines = append(lines, indent+"import "+mode+";")
	}

	if keep, found := pickValue(o.statements, "set protocols <OSPF> import-keep-filtered <enable|disable>"); found {
		lines = append(lines, indent+"import keep filtered "+onOff(keep == "enable", "yes|no")+";")
	}

	for _, limit := range []string{"import", "receive", "export"} {
		value, found := pickValue(o.statements, "set protocols <OSPF> "+limit+"-limit <INT>")
		if !found {
			continue
		}
		action, found := pickValue(o.statements, "set protocols <OSPF> "+limit+"-limit-action <ACTION>")
		if !found {
			action = "disable"
		}
		lines = append(lines, fmt.Sprintf("%s%s limit %s action %s;", indent, limit, value, action))
	}

	if filter := o.exportFilter(); len(filter) > 0 {
		lines = append(lines, indent+"export filter {")
		lines = append(lines, filter...)
		lines = append(lines, indent+"};")
	} else {
		lines = append(lines, indent+"export none;")
	}

	return lines
}

func indentLines(text, indent string) []string {
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		lines = append(lines, indent+line)
	}
	return lines
}

func (o *ospfInstance) exportFilter() []string {
	indent := "      "
	var lines []string

	static, defaultRoute, defaultName := "floofos_static4", "0.0.0.0/0", "default4"
	if o.family == "ospfv3" {
		static, defaultRoute, defaultName = "floofos_static6", "::/0", "default6"
	}

	redistribute := func(source, option string) (string, bool) {
		var found []*Statement
		for _, statement := range o.statements {
			if statement.Tokens[2] == "redistribute" && statement.Tokens[3] == source &&
				commandOf(statement) == "set protocols <OSPF> redistribute <SOURCE> "+option {
				found = append(found, statement)
			}
		}
		if len(found) == 0 {
			return "", false
		}
		return lastValue(found), true
	}

	for _, source := range []string{"default-route", "static", "connected", "kernel", "bgp"} {
		enabled, found := redistribute(source, "<enable|disable>")
		if !found || enabled != "enable" {
			continue
		}

		var condition string
		switch source {
		case "default-route":
			condition = fmt.Sprintf("net = %s && proto = %q", defaultRoute, defaultName)
		case "static":
			condition = fmt.Sprintf("source = RTS_STATIC && proto = %q", static)
		case "connected":
			condition = "source = RTS_DEVICE"
		case "kernel":
			condition = "source = RTS_INHERIT"
		case "bgp":
			condition = "source = RTS_BGP"
			var terms []string
			for _, statement := range pickRows(o.statements, "set protocols <OSPF> redistribute bgp match-community <COMMUNITY>") {
				parts := strings.Split(statement.Values[0], ":")
				attribute := "bgp_community"
				if len(parts) == 3 {
					attribute = "bgp_large_community"
				}
				terms = append(terms, fmt.Sprintf("(%s) ~ %s", strings.Join(parts, ", "), attribute))
			}
			if len(terms) == 1 {
				condition += " && " + terms[0]
			} else if len(terms) > 1 {
				condition += " && (" + strings.Join(terms, " || ") + ")"
			}
		}

		lines = append(lines, indent+"if "+condition+" then {")
		if metric, found := redistribute(source, "metric <INT>"); found {
			kind, _ := redistribute(source, "metric-type <1|2>")
			if kind == "1" {
				lines = append(lines, indent+"  ospf_metric1 = "+metric+";")
			} else {
				lines = append(lines, indent+"  ospf_metric2 = "+metric+";")
			}
		}
		if tag, found := redistribute(source, "tag <INT>"); found {
			lines = append(lines, indent+"  ospf_tag = "+tag+";")
		}
		lines = append(lines, indent+"  accept;", indent+"}")
	}

	hook, hooked := pickValue(o.statements, `set protocols <OSPF> hook export "<BIRD>"`)
	if hooked {
		lines = append(lines, indentLines(plain(hook), indent)...)
	}

	if len(lines) == 0 {
		return nil
	}
	return append(lines, indent+"reject;")
}

func (a *ospfArea) render(family string) []string {
	indent := "    "
	lines := []string{"  area " + a.id + " {"}

	switch value, _ := pickValue(a.statements, "set protocols <OSPF> area <AREA-ID> type <normal|stub|nssa>"); value {
	case "stub":
		lines = append(lines, indent+"stub yes;")
	case "nssa":
		lines = append(lines, indent+"nssa;")
	}

	for _, command := range []string{
		"set protocols <OSPF> area <AREA-ID> summary <enable|disable>",
		"set protocols <OSPF> area <AREA-ID> default-nssa <enable|disable>",
		"set protocols <OSPF> area <AREA-ID> default-cost <INT>",
		"set protocols <OSPF> area <AREA-ID> default-cost2 <INT>",
		"set protocols <OSPF> area <AREA-ID> translator <enable|disable>",
		"set protocols <OSPF> area <AREA-ID> translator-stability <SECONDS>",
	} {
		if statements := pickRows(a.statements, command); len(statements) > 0 {
			lines = append(lines, indent+birdLine(statements[0].Leaf.Row, []string{lastValue(statements)}))
		}
	}

	lines = append(lines, a.networkBlock("networks", "range", indent)...)
	lines = append(lines, a.networkBlock("external", "nssa-range", indent)...)
	lines = append(lines, a.stubnets(indent)...)

	for _, link := range a.links {
		lines = append(lines, link.render(family, indent)...)
	}

	return append(lines, "  };")
}

type areaNetwork struct {
	prefix  string
	options map[string]string
}

func (a *ospfArea) collect(keyword string) []*areaNetwork {
	var networks []*areaNetwork
	index := map[string]*areaNetwork{}
	for _, statement := range a.statements {
		tokens := statement.Tokens
		if len(tokens) < 6 || tokens[4] != keyword {
			continue
		}
		prefix := tokens[5]
		network := index[prefix]
		if network == nil {
			network = &areaNetwork{prefix: prefix, options: map[string]string{}}
			index[prefix] = network
			networks = append(networks, network)
		}
		if len(tokens) >= 8 {
			network.options[tokens[6]] = tokens[7]
		}
	}
	return networks
}

func (a *ospfArea) networkBlock(block, keyword, indent string) []string {
	networks := a.collect(keyword)
	if len(networks) == 0 {
		return nil
	}

	lines := []string{indent + block + " {"}
	for _, network := range networks {
		line := network.prefix
		if network.options["hidden"] == "enable" {
			line += " hidden"
		}
		if tag := network.options["tag"]; tag != "" {
			line += " tag " + tag
		}
		lines = append(lines, indent+"  "+line+";")
	}
	return append(lines, indent+"};")
}

func (a *ospfArea) stubnets(indent string) []string {
	var lines []string
	for _, network := range a.collect("stubnet") {
		var options []string
		for _, option := range []string{"hidden", "summary"} {
			if value := network.options[option]; value != "" {
				options = append(options, option+" "+onOff(value == "enable", "yes|no")+";")
			}
		}
		if cost := network.options["cost"]; cost != "" {
			options = append(options, "cost "+cost+";")
		}
		if len(options) == 0 {
			lines = append(lines, indent+"stubnet "+network.prefix+";")
		} else {
			lines = append(lines, indent+"stubnet "+network.prefix+" { "+strings.Join(options, " ")+" };")
		}
	}
	return lines
}

var networkTypes = map[string]string{
	"broadcast":           "broadcast",
	"point-to-point":      "ptp",
	"non-broadcast":       "nbma",
	"point-to-multipoint": "ptmp",
}

func (l *ospfLink) render(family, indent string) []string {
	header := indent + "interface " + Quote(l.name)
	if l.kind == "virtual-link" {
		header = indent + "virtual link " + l.name
	}

	type option struct {
		row        int
		statements []*Statement
	}
	byRow := map[int]*option{}
	var options []*option
	var neighbors []string
	neighborOptions := map[string]string{}
	type key struct {
		id     string
		values map[string]string
	}
	var keys []*key
	keyIndex := map[string]*key{}

	for _, statement := range l.statements {
		tokens := statement.Tokens
		if len(tokens) <= 6 {
			continue
		}
		switch tokens[6] {
		case "instance-id":
			header += " instance " + statement.Values[0]
			continue
		case "neighbor":
			address := tokens[7]
			if _, seen := neighborOptions[address]; !seen {
				neighbors = append(neighbors, address)
				neighborOptions[address] = ""
			}
			if len(tokens) >= 10 && tokens[8] == "eligible" {
				neighborOptions[address] = tokens[9]
			}
			continue
		case "key":
			id := tokens[7]
			if keyIndex[id] == nil {
				keyIndex[id] = &key{id: id, values: map[string]string{}}
				keys = append(keys, keyIndex[id])
			}
			keyIndex[id].values[tokens[8]] = statement.Values[0]
			continue
		}

		index := statement.Leaf.Row.Index
		if byRow[index] == nil {
			byRow[index] = &option{row: index}
			options = append(options, byRow[index])
		}
		byRow[index].statements = append(byRow[index].statements, statement)
	}

	sort.Slice(options, func(i, j int) bool { return options[i].row < options[j].row })

	var body []string
	inner := indent + "  "
	for _, entry := range options {
		row := entry.statements[0].Leaf.Row
		value := lastValue(entry.statements)
		switch {
		case strings.HasSuffix(row.Command, " passive <enable|disable>"):
			body = append(body, inner+"stub "+onOff(value == "enable", "yes|no")+";")
		case strings.HasSuffix(row.Command, " network <TYPE>"):
			body = append(body, inner+"type "+networkTypes[value]+";")
		default:
			if line := birdLine(row, []string{value}); line != "" {
				body = append(body, inner+line)
			}
		}
	}

	if len(neighbors) > 0 {
		body = append(body, inner+"neighbors {")
		for _, address := range neighbors {
			line := address
			if neighborOptions[address] == "enable" {
				line += " eligible"
			}
			body = append(body, inner+"  "+line+";")
		}
		body = append(body, inner+"};")
	}

	for _, entry := range keys {
		var parts []string
		parts = append(parts, "id "+entry.id+";")
		if algorithm := entry.values["algorithm"]; algorithm != "" {
			parts = append(parts, "algorithm "+strings.ReplaceAll(algorithm, "-", " ")+";")
		}
		for _, field := range []struct{ option, bird string }{
			{"generate-from", "generate from"}, {"generate-to", "generate to"},
			{"accept-from", "accept from"}, {"accept-to", "accept to"},
			{"valid-from", "from"}, {"valid-to", "to"},
		} {
			if value := entry.values[field.option]; value != "" {
				parts = append(parts, field.bird+" "+value+";")
			}
		}
		body = append(body, inner+"password "+entry.values["secret"]+" { "+strings.Join(parts, " ")+" };")
	}

	if len(body) == 0 {
		return []string{header + ";"}
	}

	lines := []string{header + " {"}
	lines = append(lines, body...)
	return append(lines, indent+"};")
}
