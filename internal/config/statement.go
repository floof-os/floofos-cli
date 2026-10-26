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
	tokens := make([]string, 0, 8)
	quoted := false
	start := -1

	for position := 0; position < len(statement); position++ {
		char := statement[position]

		if char == '"' {
			quoted = !quoted
			if start < 0 {
				start = position
			}
			continue
		}

		if (char == ' ' || char == '\t') && !quoted {
			if start >= 0 {
				tokens = append(tokens, statement[start:position])
				start = -1
			}
			continue
		}

		if start < 0 {
			start = position
		}
	}

	if start >= 0 {
		tokens = append(tokens, statement[start:])
	}

	return tokens
}

func joinedLength(tokens []string) int {
	if len(tokens) == 0 {
		return 0
	}

	total := len(tokens) - 1
	for _, token := range tokens {
		total += len(token)
	}

	return total
}

func Normalize(statement string) string {
	return strings.Join(Tokenize(statement), " ")
}

func Key(statement string) string {
	return keyFromTokens(Tokenize(statement))
}

func keyFromTokens(tokens []string) string {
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
	if len(tokens) < 2 {
		return rule{}, false
	}

	for _, candidate := range schemaIndex[tokens[1]] {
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
