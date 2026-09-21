/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package config

import "strings"

const (
	valuesOneOrMore  = -1
	valuesZeroOrMore = -2
)

type rule struct {
	pattern []string
	values  int
	multi   bool
}

func Tokenize(statement string) []string {
	var tokens []string
	var current strings.Builder
	quoted := false

	for _, char := range statement {
		switch {
		case char == '"':
			quoted = !quoted
			current.WriteRune(char)
		case (char == ' ' || char == '\t') && !quoted:
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(char)
		}
	}

	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens
}

func Normalize(statement string) string {
	return strings.Join(Tokenize(statement), " ")
}

func Key(statement string) string {
	tokens := Tokenize(statement)
	if len(tokens) == 0 {
		return ""
	}

	matched, found := matchRule(tokens)
	if !found || matched.multi {
		return strings.Join(tokens, " ")
	}

	return strings.Join(tokens[:len(matched.pattern)], " ")
}

func matchRule(tokens []string) (rule, bool) {
	for _, candidate := range schemaRules {
		if candidate.matches(tokens) {
			return candidate, true
		}
	}
	return rule{}, false
}

func (r rule) matches(tokens []string) bool {
	if len(tokens) < len(r.pattern) {
		return false
	}

	for index, want := range r.pattern {
		if want != "*" && want != tokens[index] {
			return false
		}
	}

	trailing := len(tokens) - len(r.pattern)

	switch r.values {
	case valuesOneOrMore:
		return trailing >= 1
	case valuesZeroOrMore:
		return true
	default:
		return trailing == r.values
	}
}
