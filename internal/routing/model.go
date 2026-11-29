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
	"sort"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
)

type Config struct {
	Hostname   string
	Statements []*Statement
	Groups     map[string][]*Statement
	Peers      map[string][]*Statement
}

func Build(statements []string, hostname string) (*Config, []error) {
	built := &Config{
		Hostname: hostname,
		Groups:   map[string][]*Statement{},
		Peers:    map[string][]*Statement{},
	}

	var errors []error
	for _, statement := range statements {
		if !IsRoutingStatement(statement) {
			continue
		}

		parsed, err := Decode(statement)
		if err != nil {
			errors = append(errors, &Error{statement + ": " + err.Error()})
			continue
		}

		built.Statements = append(built.Statements, parsed)
		switch parsed.Leaf.Scope {
		case "peer":
			built.Peers[parsed.Params[0]] = append(built.Peers[parsed.Params[0]], parsed)
		case "peer-group":
			built.Groups[parsed.Params[0]] = append(built.Groups[parsed.Params[0]], parsed)
		}
	}

	return built, errors
}

func (c *Config) Empty() bool {
	return len(c.Statements) == 0
}

func (c *Config) Global(command string) []*Statement {
	var found []*Statement
	for _, statement := range c.Statements {
		if statement.Leaf.Scope == "" && statement.Leaf.Row.Command == command {
			found = append(found, statement)
		}
	}
	return found
}

func (c *Config) GlobalValue(command string) (string, bool) {
	found := c.Global(command)
	if len(found) == 0 {
		return "", false
	}
	return found[len(found)-1].Values[0], true
}

func (c *Config) PeerNames() []string {
	return sortedNames(c.Peers)
}

func (c *Config) GroupNames() []string {
	return sortedNames(c.Groups)
}

func sortedNames(objects map[string][]*Statement) []string {
	names := make([]string, 0, len(objects))
	for name := range objects {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Config) PeerGroup(peer string) string {
	for _, statement := range c.Peers[peer] {
		if statement.Leaf.Row.Key == "template" {
			return statement.Values[0]
		}
	}
	return ""
}

func (c *Config) BGPNeighbors() []string {
	var neighbors []string
	for _, peer := range c.PeerNames() {
		for _, statement := range c.Peers[peer] {
			if statement.Leaf.Row.Key == "neighbors" {
				neighbors = append(neighbors, statement.Values[0])
			}
		}
	}
	return neighbors
}

func (c *Config) RemoteAS(peer string) string {
	for _, statement := range c.Peers[peer] {
		if statement.Leaf.Row.Key == "asn" {
			return statement.Values[0]
		}
	}
	return ""
}

func byRow(statements []*Statement, row *Row) []*Statement {
	var found []*Statement
	for _, statement := range statements {
		if statement.Leaf.Row == row {
			found = append(found, statement)
		}
	}
	return found
}

func byRows(statements []*Statement, rows map[*Row]bool) []*Statement {
	var found []*Statement
	for _, statement := range statements {
		if rows[statement.Leaf.Row] {
			found = append(found, statement)
		}
	}
	return found
}

type Source struct {
	Statements []*Statement
	Origin     string
}

func (c *Config) Effective(peer string, rows map[*Row]bool) Source {
	if own := byRows(c.Peers[peer], rows); len(own) > 0 {
		return Source{Statements: own, Origin: "peer"}
	}

	group := c.PeerGroup(peer)
	if inherited := byRows(c.Groups[group], rows); len(inherited) > 0 {
		return Source{Statements: inherited, Origin: "peer-group " + group}
	}

	return Source{Origin: "default"}
}

func (c *Config) EffectiveRow(peer string, row *Row) Source {
	return c.Effective(peer, map[*Row]bool{row: true})
}

func rowByCommand(command string) *Row {
	for _, row := range grammar.Rows {
		if row.Command == command {
			return row
		}
	}
	panic("grammar has no row " + command)
}

func rowsByPrefix(prefix string) map[*Row]bool {
	rows := map[*Row]bool{}
	for _, row := range grammar.Rows {
		if strings.HasPrefix(row.Command, prefix) {
			rows[row] = true
		}
	}
	return rows
}

func sectionRank(tokens []string) int {
	switch {
	case len(tokens) >= 2 && tokens[1] == "routing-options":
		return 0
	case len(tokens) >= 4 && tokens[2] == "bgp" && tokens[3] == "peer-group":
		return 2
	case len(tokens) >= 4 && tokens[2] == "bgp" && tokens[3] == "peer":
		return 3
	case len(tokens) >= 3 && tokens[2] == "bgp":
		return 1
	case len(tokens) >= 3 && tokens[2] == "bfd":
		return 4
	case len(tokens) >= 3 && tokens[2] == "ospf":
		return 5
	case len(tokens) >= 3 && tokens[2] == "ospfv3":
		return 6
	}
	return 7
}

func objectKey(tokens []string) string {
	switch {
	case len(tokens) >= 5 && tokens[1] == "protocols" && tokens[2] == "bgp" &&
		(tokens[3] == "peer" || tokens[3] == "peer-group"):
		return tokens[4]
	case len(tokens) >= 5 && tokens[1] == "routing-options" && (tokens[2] == "static" || tokens[2] == "mrt" || tokens[2] == "bmp"):
		return strings.Join(tokens[2:5], " ")
	case len(tokens) >= 5 && tokens[1] == "protocols" && tokens[2] == "bfd" &&
		(tokens[3] == "interface" || tokens[3] == "neighbor"):
		return strings.Join(tokens[3:5], " ")
	case len(tokens) >= 7 && tokens[1] == "protocols" && tokens[3] == "area" &&
		(tokens[5] == "interface" || tokens[5] == "virtual-link"):
		return strings.Join(tokens[4:7], " ")
	case len(tokens) >= 5 && tokens[1] == "protocols" && tokens[3] == "area":
		return "area " + tokens[4]
	}
	return ""
}

func Sections(statements []string) [][]string {
	var sections [][]string
	previous := -1
	for _, statement := range Order(statements) {
		rank := sectionRank(config.Tokenize(statement))
		if rank != previous {
			sections = append(sections, nil)
			previous = rank
		}
		sections[len(sections)-1] = append(sections[len(sections)-1], statement)
	}
	return sections
}

func Order(statements []string) []string {
	type entry struct {
		statement string
		rank      int
		first     int
	}

	firstSeen := map[string]int{}
	entries := make([]entry, 0, len(statements))
	for index, statement := range statements {
		tokens := config.Tokenize(statement)
		rank := sectionRank(tokens)
		object := objectKey(tokens)
		key := string(rune('0'+rank)) + " " + object
		if _, seen := firstSeen[key]; !seen {
			firstSeen[key] = index
		}
		entries = append(entries, entry{statement: statement, rank: rank, first: firstSeen[key]})
	}

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].rank != entries[j].rank {
			return entries[i].rank < entries[j].rank
		}
		return entries[i].first < entries[j].first
	})

	ordered := make([]string, len(entries))
	for index, item := range entries {
		ordered[index] = item.statement
	}
	return ordered
}
