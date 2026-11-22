/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package config

import (
	"sort"
	"strings"
)

var schemaIndex = buildSchemaIndex()

type RuleSpec struct {
	Pattern string
	Values  int
	Multi   bool
}

const ValuesOneOrMore = valuesOneOrMore

var registeredRules []rule

func AddRules(specs []RuleSpec) {
	for _, spec := range specs {
		registeredRules = append(registeredRules, rule{
			pattern: strings.Fields(spec.Pattern),
			values:  spec.Values,
			multi:   spec.Multi,
		})
	}
	schemaIndex = buildSchemaIndex()
}

func buildSchemaIndex() map[string][]rule {
	index := make(map[string][]rule)

	for _, entry := range buildSchema() {
		key := ""
		if len(entry.pattern) > 1 {
			key = entry.pattern[1]
		}
		index[key] = append(index[key], entry)
	}

	return index
}

func buildSchema() []rule {
	var rules []rule

	add := func(pattern string, values int, multi bool) {
		rules = append(rules, rule{pattern: strings.Fields(pattern), values: values, multi: multi})
	}

	scalar := func(prefix string, names ...string) {
		for _, name := range names {
			add(prefix+" "+name, 1, false)
		}
	}

	freeform := func(prefix string, names ...string) {
		for _, name := range names {
			add(prefix+" "+name, valuesOneOrMore, false)
		}
	}

	list := func(prefix string, names ...string) {
		for _, name := range names {
			add(prefix+" "+name, valuesOneOrMore, true)
		}
	}

	add("set all logging", 1, false)
	add("set system logging", 1, false)
	add("set system logging routing", 1, false)
	add("set hostname", 1, false)
	add("set system time-zone", 1, false)

	add("set security firewall", 1, false)
	add("set security fail2ban", 1, false)
	scalar("set security fail2ban", "maxretry", "bantime")
	add("set security fail2ban jail *", 1, false)
	add("set security rate-limit ssh", 1, false)
	add("set security firewall rule *", valuesOneOrMore, false)

	scalar("set service ssh", "port", "root-login", "password-auth")
	list("set service ssh", "listen-address")
	add("set service ssh key *", valuesOneOrMore, true)
	freeform("set service snmp", "community", "location", "contact")

	add("create user * password", valuesOneOrMore, false)

	rules = append(rules, registeredRules...)

	sort.SliceStable(rules, func(i, j int) bool {
		return len(rules[i].pattern) > len(rules[j].pattern)
	})

	return rules
}
