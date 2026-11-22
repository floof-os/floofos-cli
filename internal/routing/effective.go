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
	"strings"
)

type EffectiveLine struct {
	Key    string
	Value  string
	Source string
}

func (c *Config) EffectiveLines(peer string) []EffectiveLine {
	var lines []EffectiveLine
	families := map[*Row]map[*Row]bool{}
	for row := range tcpAORows {
		families[row] = tcpAORows
	}
	for row := range actionRows {
		families[row] = actionRows
	}
	done := map[*Row]bool{}

	for _, row := range grammar.Rows {
		if row.Level != "PEER-ONLY" && row.Level != "FLEX" {
			continue
		}
		if done[row] {
			continue
		}

		source := c.EffectiveRow(peer, row)
		if family := families[row]; family != nil {
			for member := range family {
				done[member] = true
			}
			source = c.Effective(peer, family)
		}

		if len(source.Statements) == 0 {
			if row == authRow && len(c.EffectiveRow(peer, passwordRow).Statements) > 0 {
				lines = append(lines, EffectiveLine{Key: flexName(row), Value: "md5", Source: "automatic (session password)"})
				continue
			}
			option := strings.TrimPrefix(row.Command, "set protocols bgp <SCOPE> ")
			if row.Default != "" && !strings.HasPrefix(row.Default, "-") && families[row] == nil && !strings.Contains(option, "> ") {
				lines = append(lines, EffectiveLine{Key: flexName(row), Value: row.Default, Source: "default"})
			}
			continue
		}

		for _, statement := range source.Statements {
			key, value := splitStatement(statement)
			lines = append(lines, EffectiveLine{Key: key, Value: value, Source: source.Origin})
		}
	}

	return lines
}

func splitStatement(statement *Statement) (string, string) {
	tokens := statement.Tokens[4:]
	values := len(statement.Values) + len(statement.Match)
	if values == 0 || values > len(tokens) {
		return strings.Join(tokens, " "), ""
	}
	if len(statement.Match) > 0 {
		return strings.Join(tokens[:len(tokens)-values], " "), strings.Join(tokens[len(tokens)-values:], " ")
	}
	return strings.Join(tokens[:len(tokens)-len(statement.Values)], " "), strings.Join(statement.Values, " ")
}
