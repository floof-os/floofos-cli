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
	"bytes"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	PlaceholderASN      = "4200000000"
	PlaceholderRouterID = "127.0.0.1"
)

type Rendered struct {
	Pathvector string
	OSPF       string
}

func Render(c *Config) (*Rendered, error) {
	document := &yaml.Node{Kind: yaml.MappingNode}
	root := mapping{document}

	if asn, found := c.GlobalValue("set protocols bgp asn <ASN>"); found {
		root.set("asn", intNode(asn))
	} else {
		root.set("asn", intNode(PlaceholderASN))
	}

	if routerID, found := c.GlobalValue("set routing-options router-id <IPv4>"); found {
		root.set("router-id", stringNode(routerID))
	} else {
		root.set("router-id", stringNode(PlaceholderRouterID))
	}

	for _, key := range []string{"source4", "source6", "prefixes"} {
		c.writeGlobalKey(root, key)
	}

	hasPeers := len(c.Peers) > 0
	for _, row := range grammar.Rows {
		if row.Level != "BGP-GLOBAL" || row.Key == "asn" || row.Key == "prefixes" || strings.HasPrefix(row.Key, "optimizer.") {
			continue
		}
		if len(c.globalRow(row)) == 0 && (row.Key == "default-route" || !hasPeers && row.Key == "rpki-enable") {
			root.set(row.Key, boolNode(false))
			continue
		}
		c.writeRow(root, row, c.globalRow(row))
	}

	c.writeGlobalKey(root, "merge-paths")

	kernel := &yaml.Node{Kind: yaml.MappingNode}
	for _, row := range grammar.Rows {
		if strings.HasPrefix(row.Key, "kernel.") {
			c.writeRow(mapping{kernel}, row, c.globalRow(row))
		}
	}
	c.appendKernelProtocols(mapping{kernel})
	if len(kernel.Content) > 0 {
		root.set("kernel", kernel)
	}

	optimizer := &yaml.Node{Kind: yaml.MappingNode}
	for _, row := range grammar.Rows {
		if row.Level == "BGP-GLOBAL" && strings.HasPrefix(row.Key, "optimizer.") {
			c.writeRow(mapping{optimizer}, row, c.globalRow(row))
		}
	}
	if len(optimizer.Content) > 0 {
		root.set("optimizer", optimizer)
	}

	if global := c.globalConfig(); global != "" {
		root.set("global-config", literalNode(global))
	}

	if names := c.GroupNames(); len(names) > 0 {
		templates := &yaml.Node{Kind: yaml.MappingNode}
		for _, name := range names {
			mapping{templates}.set(name, c.renderTemplate(name))
		}
		root.set("templates", templates)
	}

	if names := c.PeerNames(); len(names) > 0 {
		peers := &yaml.Node{Kind: yaml.MappingNode}
		for _, name := range names {
			mapping{peers}.set(name, c.renderPeer(name))
		}
		root.set("peers", peers)
	}

	var buffer bytes.Buffer
	encoder := yaml.NewEncoder(&buffer)
	encoder.SetIndent(2)
	if err := encoder.Encode(document); err != nil {
		return nil, err
	}
	encoder.Close()

	return &Rendered{Pathvector: buffer.String(), OSPF: c.renderOSPF()}, nil
}

type mapping struct {
	node *yaml.Node
}

func (m mapping) set(key string, value *yaml.Node) {
	m.node.Content = append(m.node.Content, stringNode(key), value)
}

func stringNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func quotedNode(value string) *yaml.Node {
	node := stringNode(value)
	node.Style = yaml.DoubleQuotedStyle
	return node
}

func literalNode(text string) *yaml.Node {
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	node := stringNode(text)
	node.Style = yaml.LiteralStyle
	return node
}

func intNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: value}
}

func floatNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: value}
}

func boolNode(value bool) *yaml.Node {
	if value {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"}
}

func (c *Config) globalRow(row *Row) []*Statement {
	var found []*Statement
	for _, statement := range c.Statements {
		if statement.Leaf.Row == row && statement.Leaf.Scope == "" {
			found = append(found, statement)
		}
	}
	return found
}

func (c *Config) writeGlobalKey(root mapping, key string) {
	for _, row := range grammar.Rows {
		if row.Key == key && (row.Level == "ROUTING-OPTIONS" || row.Level == "BGP-GLOBAL") {
			c.writeRow(root, row, c.globalRow(row))
			return
		}
	}
}

func yamlKey(row *Row) string {
	key := row.Key
	if position := strings.LastIndex(key, "."); position >= 0 {
		key = key[position+1:]
	}
	return key
}

func (c *Config) writeRow(target mapping, row *Row, statements []*Statement) {
	if len(statements) == 0 {
		return
	}
	if value := yamlValue(row, statements); value != nil {
		target.set(yamlKey(row), value)
	}
}

func plain(value string) string {
	if strings.HasPrefix(value, `"`) {
		if text, err := Unquote(value); err == nil {
			return text
		}
	}
	return value
}

func yamlValue(row *Row, statements []*Statement) *yaml.Node {
	last := statements[len(statements)-1]

	switch row.Type {
	case "BOOL":
		return boolNode(last.Values[0] == "enable")
	case "INT", "ASN":
		return intNode(last.Values[0])
	case "FLOAT":
		return floatNode(last.Values[0])
	case "TEXT-BIRD":
		return literalNode(plain(last.Values[0]))
	case "LIST<COMMUNITY>":
		sequence := &yaml.Node{Kind: yaml.SequenceNode}
		for _, statement := range statements {
			sequence.Content = append(sequence.Content, quotedNode(statement.Values[0]))
		}
		return sequence
	case "LIST<ASN>":
		sequence := &yaml.Node{Kind: yaml.SequenceNode}
		for _, statement := range statements {
			if strings.Contains(row.MapsTo, `"<ASN>"`) {
				sequence.Content = append(sequence.Content, quotedNode(statement.Values[0]))
			} else {
				sequence.Content = append(sequence.Content, intNode(statement.Values[0]))
			}
		}
		return sequence
	case "MAP<ASN,INT>", "MAP<COMMUNITY,INT>":
		mapped := &yaml.Node{Kind: yaml.MappingNode}
		for _, statement := range statements {
			key := statement.Params[len(statement.Params)-1]
			keyNode := intNode(key)
			if row.Type == "MAP<COMMUNITY,INT>" {
				keyNode = quotedNode(key)
			}
			mapped.Content = append(mapped.Content, keyNode, intNode(statement.Values[0]))
		}
		return mapped
	case "MAP<CIDR,LIST<COMMUNITY>>", "MAP<ASN,LIST<ASN>>":
		mapped := &yaml.Node{Kind: yaml.MappingNode}
		lists := map[string]*yaml.Node{}
		for _, statement := range statements {
			key := statement.Params[len(statement.Params)-1]
			list, found := lists[key]
			if !found {
				list = &yaml.Node{Kind: yaml.SequenceNode}
				lists[key] = list
				keyNode := stringNode(key)
				if row.Type == "MAP<ASN,LIST<ASN>>" {
					keyNode = intNode(key)
				}
				mapped.Content = append(mapped.Content, keyNode, list)
			}
			if row.Type == "MAP<ASN,LIST<ASN>>" {
				list.Content = append(list.Content, intNode(statement.Values[0]))
			} else {
				list.Content = append(list.Content, quotedNode(statement.Values[0]))
			}
		}
		return mapped
	}

	if strings.HasPrefix(row.Type, "LIST<") {
		sequence := &yaml.Node{Kind: yaml.SequenceNode}
		for _, statement := range statements {
			value := plain(statement.Values[0])
			if address, zone, found := strings.Cut(value, "%"); found && row.Key == "neighbors" {
				value = address + "%'" + zone + "'"
			}
			sequence.Content = append(sequence.Content, stringNode(value))
		}
		return sequence
	}

	if row.Key == "password" {
		return quotedNode(plain(last.Values[0]))
	}

	return stringNode(plain(last.Values[0]))
}

func (c *Config) appendKernelProtocols(kernel mapping) {
	automatic := map[string][]string{
		"source4": {"accept4", "OSPF4", "floofos_static4"},
		"source6": {"accept6", "OSPF6", "floofos_static6"},
	}

	for _, source := range []string{"source4", "source6"} {
		found := false
		for _, row := range grammar.Rows {
			if row.Key == source && len(c.globalRow(row)) > 0 {
				found = true
			}
		}
		if !found {
			continue
		}

		key := automatic[source][0]
		var list *yaml.Node
		for index := 0; index+1 < len(kernel.node.Content); index += 2 {
			if kernel.node.Content[index].Value == key {
				list = kernel.node.Content[index+1]
			}
		}
		if list == nil {
			list = &yaml.Node{Kind: yaml.SequenceNode}
			kernel.set(key, list)
		}

		for _, protocol := range automatic[source][1:] {
			present := false
			for _, item := range list.Content {
				if item.Value == protocol {
					present = true
				}
			}
			if !present {
				list.Content = append(list.Content, stringNode(protocol))
			}
		}
	}
}

func isGenerated(row *Row) bool {
	return strings.HasSuffix(row.Key, "(generated)")
}

func isHook(row *Row) bool {
	return row.Group == "HOOK" && row.Level == "FLEX"
}

func perPeerKey(row *Row) bool {
	switch row.Key {
	case "session-global", "pre-import-filter", "pre-import-accept", "pre-export", "prefixes", "filter-never-via-route-servers":
		return true
	}
	return false
}

func scopedRows() []*Row {
	var rows []*Row
	for _, row := range grammar.Rows {
		if (row.Level == "FLEX" || row.Level == "PEER-ONLY") && !isHook(row) {
			rows = append(rows, row)
		}
	}
	for _, row := range grammar.Rows {
		if isHook(row) {
			rows = append(rows, row)
		}
	}
	return rows
}

func (c *Config) renderTemplate(name string) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	target := mapping{node}

	for _, row := range scopedRows() {
		if isGenerated(row) || perPeerKey(row) {
			continue
		}
		c.writeRow(target, row, byRow(c.Groups[name], row))
	}

	return node
}

func (c *Config) localPrependPath(peer string) *yaml.Node {
	local := c.EffectiveRow(peer, localASRow)
	prepends := c.EffectiveRow(peer, prependsRow)
	if len(local.Statements) == 0 || len(prepends.Statements) == 0 {
		return nil
	}
	count, _ := strconv.Atoi(lastValue(prepends.Statements))
	if count == 0 {
		return nil
	}

	path := &yaml.Node{Kind: yaml.SequenceNode}
	for index := 0; index < count; index++ {
		path.Content = append(path.Content, intNode(lastValue(local.Statements)))
	}
	for _, statement := range c.EffectiveRow(peer, prependPathRow).Statements {
		path.Content = append(path.Content, intNode(statement.Values[0]))
	}
	return path
}

func (c *Config) renderPeer(name string) *yaml.Node {
	node := &yaml.Node{Kind: yaml.MappingNode}
	target := mapping{node}
	own := c.Peers[name]

	for _, row := range scopedRows() {
		switch {
		case row.Key == "session-global":
			if text := c.sessionGlobal(name); text != "" {
				target.set("session-global", literalNode(text))
			}
		case row.Key == "pre-import-filter":
			if text := c.preImportFilter(name); text != "" {
				target.set("pre-import-filter", literalNode(text))
			}
		case row.Key == "pre-import-accept":
			if text := c.preImportAccept(name); text != "" {
				target.set("pre-import-accept", literalNode(text))
			}
		case row.Key == "pre-export":
			if text := c.preExport(name); text != "" {
				target.set("pre-export", literalNode(text))
			}
		case row.Key == "prefixes":
			if entries := c.irrPrefixes(name); len(entries) > 0 {
				sequence := &yaml.Node{Kind: yaml.SequenceNode}
				for _, entry := range entries {
					sequence.Content = append(sequence.Content, stringNode(entry))
				}
				target.set("prefixes", sequence)
			}
		case row.Key == "filter-never-via-route-servers":
			source := c.EffectiveRow(name, row)
			switch {
			case len(source.Statements) == 0:
			case source.Statements[len(source.Statements)-1].Values[0] == "enable":
				target.set(row.Key, boolNode(true))
			case source.Origin == "peer":
				target.set(row.Key, boolNode(false))
			}
		case row.Key == "remove-private-asns" && c.earlyPrivateRemoval(name):
			target.set(row.Key, boolNode(false))
		case (row.Key == "prepends" || row.Key == "prepend-path") && c.localPrependPath(name) != nil:
			if row.Key == "prepends" {
				target.set(row.Key, intNode("0"))
			} else {
				target.set(row.Key, c.localPrependPath(name))
			}
		case isGenerated(row):
		default:
			c.writeRow(target, row, byRow(own, row))
		}
	}

	return node
}
