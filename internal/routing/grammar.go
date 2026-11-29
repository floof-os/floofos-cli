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
	"encoding/csv"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	cli "github.com/floof-os/floofos-cli"
)

type Row struct {
	Index       int
	Level       string
	Group       string
	Key         string
	Command     string
	Type        string
	Default     string
	Description string
	Values      string
	MapsTo      string
	Output      string
	Notes       string
}

type TokenKind int

const (
	Keyword TokenKind = iota
	Choice
	Param
)

type Token struct {
	Kind    TokenKind
	Text    string
	Quoted  bool
	Choices []string
	Min     uint64
	Max     uint64
	Ranged  bool
}

type Leaf struct {
	Row    *Row
	Scope  string
	Family string
	Link   string
	Path   []*Token
	Match  bool
}

type Node struct {
	Word     string
	Token    *Token
	Parent   *Node
	Children []*Node
	Leaf     *Leaf
}

type Grammar struct {
	Rows   []*Row
	Leaves []*Leaf
	Root   *Node
}

var grammar = mustLoad(cli.Grammar)

var rangePattern = regexp.MustCompile(`^(\d+)-(\d+)$`)

func mustLoad(data []byte) *Grammar {
	loaded, err := load(data)
	if err != nil {
		panic(err)
	}
	return loaded
}

func load(data []byte) (*Grammar, error) {
	records, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("reading grammar: %w", err)
	}

	loaded := &Grammar{Root: &Node{}}
	var sources []string

	for index, record := range records[1:] {
		if len(record) < 12 {
			return nil, fmt.Errorf("grammar row %d has %d columns", index+2, len(record))
		}

		row := &Row{
			Index:       index + 1,
			Level:       record[0],
			Group:       record[1],
			Key:         record[2],
			Command:     record[3],
			Type:        record[4],
			Default:     record[5],
			Description: record[6],
			Values:      record[7],
			MapsTo:      record[8],
			Output:      record[9],
			Notes:       record[11],
		}
		loaded.Rows = append(loaded.Rows, row)

		if position := strings.Index(row.Values, "SOURCE ="); position >= 0 {
			sources = splitChoices(row.Values[position+len("SOURCE ="):])
		}
	}

	for _, row := range loaded.Rows {
		if !configurable(row) {
			continue
		}

		for _, leaf := range expand(row, sources) {
			if err := loaded.insert(leaf); err != nil {
				return nil, err
			}
			loaded.Leaves = append(loaded.Leaves, leaf)
		}
	}

	return loaded, nil
}

func configurable(row *Row) bool {
	switch row.Level {
	case "ROUTING-OPTIONS", "BGP-GLOBAL", "PEER-ONLY", "FLEX", "BFD", "OSPF", "OSPFV2-ONLY", "OSPFV3-ONLY", "FIREWALL":
		return true
	}
	return false
}

func splitChoices(values string) []string {
	var choices []string
	for _, part := range strings.Split(values, "|") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			choices = append(choices, trimmed)
		}
	}
	return choices
}

func expand(row *Row, sources []string) []*Leaf {
	words := strings.Fields(row.Command)
	if len(words) == 0 || words[0] != "set" {
		return nil
	}

	paths := [][]*Token{nil}
	match := false

	for index, word := range words[1:] {
		var options [][]*Token

		switch word {
		case "<SCOPE>":
			options = [][]*Token{
				{keyword("peer"), param("NAME", false)},
				{keyword("peer-group"), param("GROUP", false)},
			}
		case "<OSPF>":
			options = [][]*Token{{keyword("ospf")}, {keyword("ospfv3")}}
		case "<TERMS>":
			options = [][]*Token{
				{keyword("control-plane")},
				{keyword("filter"), param("NAME", false)},
			}
		case "<LINK>":
			options = [][]*Token{
				{keyword("interface"), param("IFNAME", false)},
				{keyword("virtual-link"), param("ROUTER-ID", false)},
			}
		case "<SOURCE>":
			for _, source := range sources {
				options = append(options, []*Token{keyword(source)})
			}
		case "[<MATCH>]":
			if index < len(words)-2 {
				options = matchOptions()
				break
			}
			match = true
			continue
		default:
			options = [][]*Token{{parseToken(word)}}
		}

		var next [][]*Token
		for _, path := range paths {
			for _, option := range options {
				next = append(next, append(append([]*Token{}, path...), option...))
			}
		}
		paths = next
	}

	leaves := make([]*Leaf, 0, len(paths))
	for _, path := range paths {
		leaves = append(leaves, annotate(&Leaf{Row: row, Path: path, Match: match}))
	}
	return leaves
}

func annotate(leaf *Leaf) *Leaf {
	words := make([]string, len(leaf.Path))
	for index, token := range leaf.Path {
		if token.Kind == Keyword {
			words[index] = token.Text
		}
	}

	if len(words) >= 3 && words[0] == "protocols" && words[1] == "bgp" &&
		(words[2] == "peer" || words[2] == "peer-group") {
		leaf.Scope = words[2]
	}

	if len(words) >= 2 && words[0] == "protocols" && (words[1] == "ospf" || words[1] == "ospfv3") {
		leaf.Family = words[1]
		if len(words) >= 5 && words[2] == "area" && (words[4] == "interface" || words[4] == "virtual-link") {
			leaf.Link = words[4]
		}
	}

	return leaf
}

func keyword(word string) *Token {
	return &Token{Kind: Keyword, Text: word}
}

func param(name string, quoted bool) *Token {
	return &Token{Kind: Param, Text: name, Quoted: quoted}
}

func parseToken(word string) *Token {
	quoted := false
	if len(word) > 2 && strings.HasPrefix(word, `"`) && strings.HasSuffix(word, `"`) {
		quoted = true
		word = word[1 : len(word)-1]
	}

	if !strings.HasPrefix(word, "<") || !strings.HasSuffix(word, ">") {
		return keyword(word)
	}

	inner := word[1 : len(word)-1]

	if strings.Contains(inner, "|") {
		return &Token{Kind: Choice, Text: inner, Choices: splitChoices(inner)}
	}

	if match := rangePattern.FindStringSubmatch(inner); match != nil {
		low, _ := strconv.ParseUint(match[1], 10, 64)
		high, _ := strconv.ParseUint(match[2], 10, 64)
		return &Token{Kind: Param, Text: inner, Ranged: true, Min: low, Max: high}
	}

	return param(inner, quoted)
}

func (t *Token) Placeholder() string {
	switch t.Kind {
	case Keyword:
		return t.Text
	case Choice:
		return "<" + t.Text + ">"
	}
	if t.Quoted {
		return `"<` + t.Text + `>"`
	}
	return "<" + t.Text + ">"
}

func (g *Grammar) insert(leaf *Leaf) error {
	current := g.Root
	for _, token := range leaf.Path {
		next, err := current.descend(token)
		if err != nil {
			return fmt.Errorf("grammar row %d: %w", leaf.Row.Index, err)
		}
		current = next
	}

	if current.Leaf != nil {
		return fmt.Errorf("grammar rows %d and %d both define %q",
			current.Leaf.Row.Index, leaf.Row.Index, leaf.Text())
	}
	current.Leaf = leaf

	if leaf.Match {
		return attachMatchSuffix(current, leaf)
	}

	return nil
}

func (n *Node) descend(token *Token) (*Node, error) {
	for _, child := range n.Children {
		if child.Token.Kind == token.Kind && child.Token.Text == token.Text {
			return child, nil
		}
	}

	if token.Kind != Keyword {
		for _, child := range n.Children {
			if child.Token.Kind != Keyword {
				return nil, fmt.Errorf("%s and %s share one position",
					child.Token.Placeholder(), token.Placeholder())
			}
		}
	}

	child := &Node{Token: token, Parent: n}
	if token.Kind == Keyword {
		child.Word = token.Text
	}
	n.Children = append(n.Children, child)
	return child, nil
}

var matchWords = []string{"exact", "orlonger", "longer", "upto", "prefix-length-range"}

func matchOptions() [][]*Token {
	var options [][]*Token
	for _, word := range matchWords {
		switch word {
		case "upto":
			options = append(options, []*Token{keyword(word), param("/LEN", false)})
		case "prefix-length-range":
			options = append(options, []*Token{keyword(word), param("/MIN-/MAX", false)})
		default:
			options = append(options, []*Token{keyword(word)})
		}
	}
	return options
}

func (n *Node) keywordChild(word string) *Node {
	for _, child := range n.Children {
		if child.Token.Kind == Keyword && child.Word == word {
			return child
		}
	}
	return nil
}

func (n *Node) offered() []*Node {
	if exact := n.keywordChild("exact"); exact != nil && len(exact.Children) > 0 {
		return append(append([]*Node{}, n.Children...), exact.Children...)
	}
	return n.Children
}

func attachMatchSuffix(node *Node, leaf *Leaf) error {
	for _, word := range matchWords {
		child, err := node.descend(keyword(word))
		if err != nil {
			return err
		}

		switch word {
		case "upto":
			child, err = child.descend(param("/LEN", false))
		case "prefix-length-range":
			child, err = child.descend(param("/MIN-/MAX", false))
		}
		if err != nil {
			return err
		}

		child.Leaf = leaf
	}
	return nil
}

func (l *Leaf) Text() string {
	parts := []string{"set"}
	for _, token := range l.Path {
		parts = append(parts, token.Placeholder())
	}
	if l.Match {
		parts = append(parts, "[<MATCH>]")
	}
	return strings.Join(parts, " ")
}

func (l *Leaf) ValueCount() int {
	switch l.Row.Type {
	case "CONTAINER", "KEYWORD":
		return 0
	case "INT INT":
		return 2
	}
	return 1
}

func (l *Leaf) IsList() bool {
	switch {
	case l.Row.Type == "CONTAINER":
		return true
	case strings.HasPrefix(l.Row.Type, "LIST<"):
		return true
	case strings.HasPrefix(l.Row.Type, "MAP<") && strings.Contains(l.Row.Type, "LIST<"):
		return true
	}
	return false
}

func (l *Leaf) IsBool() bool {
	return l.Row.Type == "BOOL"
}

func (n *Node) Pattern() []string {
	var reversed []string
	for current := n; current != nil && current.Token != nil; current = current.Parent {
		if current.Token.Kind == Keyword {
			reversed = append(reversed, current.Word)
		} else {
			reversed = append(reversed, "*")
		}
	}

	pattern := make([]string, len(reversed))
	for index, word := range reversed {
		pattern[len(reversed)-1-index] = word
	}
	return pattern
}
