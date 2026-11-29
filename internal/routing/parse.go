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
	"strconv"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
)

type Error struct {
	Message string
}

func (e *Error) Error() string {
	return e.Message
}

type Statement struct {
	Verb   string
	Tokens []string
	Node   *Node
	Leaf   *Leaf
	Params []string
	Values []string
	Match  []string
}

func (s *Statement) String() string {
	return s.Verb + " " + strings.Join(s.Tokens, " ")
}

func IsRouting(tokens []string) bool {
	return len(tokens) >= 2 && (tokens[0] == "set" || tokens[0] == "delete") &&
		(tokens[1] == "routing-options" || tokens[1] == "protocols")
}

func IsRoutingStatement(statement string) bool {
	return IsRouting(config.Tokenize(statement))
}

func IsFirewall(tokens []string) bool {
	return len(tokens) >= 2 && (tokens[0] == "set" || tokens[0] == "delete") && tokens[1] == "firewall"
}

func IsFirewallStatement(statement string) bool {
	return IsFirewall(config.Tokenize(statement))
}

func IsGrammar(tokens []string) bool {
	return IsRouting(tokens) || IsFirewall(tokens)
}

func Parse(statement string) (*Statement, error) {
	tokens := config.Tokenize(statement)
	if !IsGrammar(tokens) {
		return nil, &Error{"not a routing or firewall statement"}
	}

	node, canonical, err := walk(tokens[1:])
	if err != nil {
		return nil, err
	}

	parsed := &Statement{Verb: tokens[0], Tokens: canonical, Node: node, Leaf: node.Leaf}
	if parsed.Verb == "delete" {
		return parsed, nil
	}

	if node.Leaf == nil {
		choice := boolChild(node)
		if choice == nil {
			return nil, &Error{"syntax error: incomplete command"}
		}
		parsed.Node = choice
		parsed.Leaf = choice.Leaf
		parsed.Tokens = append(parsed.Tokens, "enable")
	}

	if parsed.Leaf.Match && parsed.Node.Token.Text == "CIDR" {
		parsed.Tokens = append(parsed.Tokens, "exact")
	}

	parsed.decode()

	if err := parsed.checkContext(); err != nil {
		return nil, err
	}

	return parsed, nil
}

func Decode(statement string) (*Statement, error) {
	parsed, err := Parse(statement)
	if err != nil {
		return nil, err
	}
	if parsed.Verb != "set" {
		return nil, &Error{"not a set statement"}
	}
	return parsed, nil
}

func walk(tokens []string) (*Node, []string, error) {
	node := grammar.Root
	canonical := make([]string, 0, len(tokens)+1)

	for _, raw := range tokens {
		child, err := node.match(raw)
		if err != nil {
			exact := node.keywordChild("exact")
			if exact == nil {
				return nil, nil, err
			}
			next, nextErr := exact.match(raw)
			if nextErr != nil {
				return nil, nil, err
			}
			canonical = append(canonical, "exact")
			child = next
		}

		value, err := checkToken(child, raw)
		if err != nil {
			return nil, nil, &Error{fmt.Sprintf("invalid value `%s?': %v", raw, err)}
		}

		canonical = append(canonical, value)
		node = child
	}

	return node, canonical, nil
}

func (n *Node) match(raw string) (*Node, error) {
	var choice, value *Node
	keywords := false

	for _, child := range n.Children {
		switch child.Token.Kind {
		case Keyword:
			if child.Word == raw {
				return child, nil
			}
			keywords = true
		case Choice:
			choice = child
		case Param:
			value = child
		}
	}

	if value != nil {
		return value, nil
	}

	if choice != nil {
		for _, option := range choice.Token.Choices {
			if option == raw {
				return choice, nil
			}
		}
		if !keywords {
			return choice, nil
		}
	}

	return nil, &Error{fmt.Sprintf("unknown input `%s?'", raw)}
}

func boolChild(node *Node) *Node {
	for _, child := range node.Children {
		if child.Token.Kind == Choice && child.Leaf != nil && child.Leaf.IsBool() {
			return child
		}
	}
	return nil
}

func (s *Statement) decode() {
	var positions []int
	for index, token := range s.Leaf.Path {
		if token.Kind != Keyword {
			positions = append(positions, index)
		}
	}

	split := len(positions) - s.Leaf.ValueCount()
	for index, position := range positions {
		if index < split {
			s.Params = append(s.Params, s.Tokens[position])
		} else {
			s.Values = append(s.Values, s.Tokens[position])
		}
	}

	if len(s.Tokens) > len(s.Leaf.Path) {
		s.Match = s.Tokens[len(s.Leaf.Path):]
	}
}

func (s *Statement) prefixMatch() (string, []string) {
	if s.Leaf.Match {
		return s.Values[0], s.Match
	}
	for index, token := range s.Leaf.Path {
		if token.Kind != Param || token.Text != "CIDR" || index+1 >= len(s.Leaf.Path) {
			continue
		}
		next := s.Leaf.Path[index+1]
		switch {
		case next.Kind != Keyword:
		case next.Text == "upto" || next.Text == "prefix-length-range":
			return s.Tokens[index], s.Tokens[index+1 : index+3]
		case next.Text == "exact" || next.Text == "orlonger" || next.Text == "longer":
			return s.Tokens[index], s.Tokens[index+1 : index+2]
		}
	}
	return "", nil
}

func (s *Statement) checkContext() error {
	if cidr, match := s.prefixMatch(); len(match) > 0 {
		if err := checkMatch(cidr, match); err != nil {
			return &Error{fmt.Sprintf("invalid value `%s?': %v", strings.Join(match, " "), err)}
		}
	}

	if strings.HasPrefix(s.Leaf.Row.Command, "set routing-options static route <CIDR> ") {
		route, _ := netip.ParsePrefix(s.Params[0])
		var gateway string
		switch {
		case len(s.Params) >= 2:
			gateway = s.Params[1]
		case s.Leaf.Row.Type == "LIST<IP>" || s.Leaf.Row.Type == "IP":
			gateway = s.Values[0]
		}
		if gateway != "" {
			address, _ := netip.ParseAddr(gateway)
			if address.Is4() != route.Addr().Is4() {
				return &Error{fmt.Sprintf("invalid value `%s?': next hop and route %s are different address families", gateway, s.Params[0])}
			}
		}
	}

	if s.Leaf.Row.Type == "INT INT" {
		low, _ := strconv.ParseUint(s.Values[0], 10, 64)
		high, _ := strconv.ParseUint(s.Values[1], 10, 64)
		if low > high {
			return &Error{fmt.Sprintf("invalid value `%s?': the minimum is above the maximum", s.Values[1])}
		}
	}

	return nil
}

func checkMatch(cidr string, match []string) error {
	prefix, _ := netip.ParsePrefix(cidr)
	bits, maxBits := prefix.Bits(), prefix.Addr().BitLen()

	switch match[0] {
	case "longer":
		if bits == maxBits {
			return fmt.Errorf("a /%d has no longer prefixes", bits)
		}
	case "upto":
		length, _ := strconv.Atoi(strings.TrimPrefix(match[1], "/"))
		if length < bits || length > maxBits {
			return fmt.Errorf("expected /%d to /%d", bits, maxBits)
		}
	case "prefix-length-range":
		low, high := lengthBounds(match[1])
		if low < bits || low > high || high > maxBits {
			return fmt.Errorf("expected /%d <= /min <= /max <= /%d", bits, maxBits)
		}
	}

	return nil
}

func lengthBounds(text string) (int, int) {
	parts := strings.SplitN(text, "-", 2)
	low, _ := strconv.Atoi(strings.TrimPrefix(parts[0], "/"))
	high, _ := strconv.Atoi(strings.TrimPrefix(parts[1], "/"))
	return low, high
}

func Rules() []config.RuleSpec {
	rules := make([]config.RuleSpec, 0, len(grammar.Leaves))

	for _, leaf := range grammar.Leaves {
		var positions []int
		for index, token := range leaf.Path {
			if token.Kind != Keyword {
				positions = append(positions, index)
			}
		}

		values := leaf.ValueCount()
		end := len(leaf.Path)
		if values > 0 {
			end = positions[len(positions)-values]
		}

		words := []string{"set"}
		for _, token := range leaf.Path[:end] {
			if token.Kind == Keyword {
				words = append(words, token.Text)
			} else {
				words = append(words, "*")
			}
		}

		if leaf.Match {
			values = config.ValuesOneOrMore
		}

		rules = append(rules, config.RuleSpec{Pattern: strings.Join(words, " "), Values: values, Multi: leaf.IsList()})
	}

	return rules
}
