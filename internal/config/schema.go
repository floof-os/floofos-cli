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

	flag := func(prefix string, names ...string) {
		for _, name := range names {
			add(prefix+" "+name, valuesZeroOrMore, false)
		}
	}

	scalar("set bgp", "asn", "router-id", "rtr-server", "irr-server", "irr-query-timeout",
		"peeringdb-url", "peeringdb-query-timeout", "source4", "source6", "confederation")
	freeform("set bgp", "bgpq-args", "peeringdb-api-key", "raw-config")
	list("set bgp", "prefixes", "local-communities", "origin-communities", "blocklist",
		"blocklist-urls", "blocklist-files", "bogon-asns", "transit-asns", "bogons4", "bogons6",
		"prefix-communities", "authorized-providers")
	flag("set bgp", "accept-default", "blackhole-bogon-asns", "default-route", "keep-filtered",
		"merge-paths", "no-accept", "no-announce", "peeringdb-cache", "rpki-enable", "stun")

	scalar("set bgp system kernel", "table", "scan-time")
	list("set bgp system kernel", "accept4", "accept6", "reject4", "reject6",
		"srd-communities", "statics")
	flag("set bgp system kernel", "export", "learn", "reject-connected")

	scalar("set bgp system optimizer", "cache-size", "latency-threshold", "packet-loss-threshold",
		"probe-count", "probe-interval", "probe-timeout", "modifier")
	list("set bgp system optimizer", "targets")
	flag("set bgp system optimizer", "exit-on-cache-full", "probe-udp")

	scalar("set bgp peer *", "remote-as", "policy", "as-set")
	freeform("set bgp peer *", "description")
	list("set bgp peer *", "neighbor", "tags", "prefixes")
	flag("set bgp peer *", "shutdown")

	scalar("set bgp policy *", "remote-as", "policy", "as-set")
	freeform("set bgp policy *", "description")
	list("set bgp policy *", "neighbor", "tags", "prefixes")
	flag("set bgp policy *", "shutdown")

	add("set bgp logging", 1, false)
	add("set all logging", 1, false)
	add("set system logging", 1, false)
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

	sort.SliceStable(rules, func(i, j int) bool {
		return len(rules[i].pattern) > len(rules[j].pattern)
	})

	return rules
}
