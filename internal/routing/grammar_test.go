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
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/config"
)

func TestMain(m *testing.M) {
	config.AddRules(Rules())
	os.Exit(m.Run())
}

func sampleFor(node *Node) string {
	token := node.Token
	switch token.Kind {
	case Keyword:
		return token.Text
	case Choice:
		return token.Choices[0]
	}

	if token.Ranged {
		return strconv.FormatUint(token.Min, 10)
	}

	if token.Quoted {
		switch token.Text {
		case "URL":
			return `"https://example.com/api/"`
		case "DATETIME":
			return `"2026-01-01 00:00:00"`
		case "BIRD":
			return `"accept;"`
		}
		return `"secret"`
	}

	parent := ""
	if node.Parent != nil {
		parent = node.Parent.Word
	}

	switch token.Text {
	case "NAME":
		if parent == "mrt" {
			return "main"
		}
		return "UP1"
	case "GROUP":
		return "TRANSIT"
	case "IPv4", "ROUTER-ID", "IP", "ID":
		return "192.0.2.1"
	case "IPv6":
		return "2001:db8::1"
	case "CIDR":
		return "192.0.2.0/24"
	case "/LEN":
		return "/32"
	case "/MIN-/MAX":
		return "/24-/32"
	case "ASN":
		return "65001"
	case "ASN-RANGE":
		return "64512..65534"
	case "PREFIX-PATTERN":
		if parent == "ipv6" {
			return "fc00::/7+"
		}
		return "10.0.0.0/8{16,24}"
	case "COMMUNITY":
		if parent == "action-community" || parent == "add-community" {
			return "local-as:peer-as:9"
		}
		return "65000:100"
	case "VALUE":
		return "AS65530"
	case "URL":
		return "https://example.com/list"
	case "PATH":
		return "/etc/floofos/list"
	case "HOST:PORT":
		return "rtr.example.net:8282"
	case "HOST":
		return "rr.ntt.net"
	case "TEXT":
		return "abc"
	case "PROTOCOL":
		return "extra_static"
	case "TABLE":
		return "master4"
	case "IFNAME":
		return "ge-1-0"
	case "AREA-ID":
		return "0"
	case "KEY-ID":
		return "1"
	case "PORT":
		return "179"
	case "LOCAL-PREF":
		return "200"
	case "PERCENT":
		return "0.5"
	case "AS-SET":
		return "AS-EXAMPLE"
	case "SIZE":
		return "large"
	case "REASON", "OPTION", "ROLE", "ACTION", "ALG", "TYPE", "METHOD", "IP-PROTOCOL":
		return splitChoices(node.Leaf.Row.Values)[0]
	case "ADDRESS":
		return "198.51.100.0/24"
	case "PREFIX-LIST", "FILTER":
		return "EDGE-IN"
	case "PORT-RANGE":
		return "1024-65535"
	case "RATE":
		return "10/second"
	case "TCP-FLAGS":
		return "syn,!ack"
	case "INTERFACE":
		return "ge-1-0.100"
	}

	if node.Leaf != nil {
		if fields := strings.Fields(node.Leaf.Row.Values); len(fields) > 0 {
			if match := rangePattern.FindStringSubmatch(fields[0]); match != nil {
				return match[1]
			}
		}
	}
	return "10"
}

func leafStatement(t *testing.T, leaf *Leaf) string {
	t.Helper()
	node := grammar.Root
	words := []string{"set"}
	for _, token := range leaf.Path {
		var next *Node
		for _, child := range node.Children {
			if child.Token.Kind == token.Kind && child.Token.Text == token.Text {
				next = child
			}
		}
		if next == nil {
			t.Fatalf("%s: path token %s is not in the tree", leaf.Text(), token.Placeholder())
		}
		words = append(words, sampleFor(next))
		node = next
	}
	return strings.Join(words, " ")
}

func TestEveryGrammarLeafCanBeSetAndDeleted(t *testing.T) {
	if len(grammar.Leaves) < 600 {
		t.Fatalf("grammar has only %d leaves", len(grammar.Leaves))
	}

	for _, leaf := range grammar.Leaves {
		statement := leafStatement(t, leaf)

		parsed, err := Parse(statement)
		if err != nil {
			t.Errorf("%s (row %d): %v", statement, leaf.Row.Index, err)
			continue
		}
		if parsed.Leaf != leaf {
			t.Errorf("%s resolved to row %d, want row %d", statement, parsed.Leaf.Row.Index, leaf.Row.Index)
			continue
		}

		canonical := parsed.String()
		again, err := Parse(canonical)
		if err != nil || again.String() != canonical {
			t.Errorf("%s is not stable: %q then %v %v", statement, canonical, again, err)
			continue
		}

		key := config.Key(canonical)
		if leaf.IsList() || leaf.Match {
			if key != canonical {
				t.Errorf("%s: list statement key %q should be the whole statement", canonical, key)
			}
		} else {
			tokens := config.Tokenize(canonical)
			want := strings.Join(tokens[:len(tokens)-leaf.ValueCount()], " ")
			if key != want {
				t.Errorf("%s: key %q, want %q", canonical, key, want)
			}
		}

		deleted := "delete " + strings.TrimPrefix(canonical, "set ")
		if _, err := Parse(deleted); err != nil {
			t.Errorf("%s: %v", deleted, err)
		}
		if remaining := config.Remove([]string{canonical}, deleted); len(remaining) != 0 {
			t.Errorf("%s did not remove %s", deleted, canonical)
		}
	}
}

func TestEveryGrammarNodeHasHelpText(t *testing.T) {
	var walk func(node *Node)
	walk = func(node *Node) {
		for _, child := range node.Children {
			if child.Token.Kind != Choice && child.Description() == "" {
				t.Errorf("no help text for %s", strings.Join(child.Pattern(), " "))
			}
			walk(child)
		}
	}
	walk(grammar.Root)
}

func TestSettingAScalarTwiceReplacesTheValue(t *testing.T) {
	statements := []string{}
	for _, line := range []string{
		"set protocols bgp asn 64512",
		"set protocols bgp asn 142264",
		"set protocols bgp peer UP1 import local-pref 100",
		"set protocols bgp peer UP1 import local-pref ipv4 120",
		"set protocols bgp peer UP1 import local-pref 150",
		"set protocols bgp peer UP1 neighbor 192.0.2.1",
		"set protocols bgp peer UP1 neighbor 192.0.2.2",
		"set protocols bgp peer UP1 import import enable",
	} {
		parsed, err := Parse(line)
		if err != nil {
			if strings.HasSuffix(line, "import import enable") {
				continue
			}
			t.Fatalf("%s: %v", line, err)
		}
		statements = config.Apply(statements, parsed.String())
	}

	want := []string{
		"set protocols bgp asn 142264",
		"set protocols bgp peer UP1 import local-pref 150",
		"set protocols bgp peer UP1 import local-pref ipv4 120",
		"set protocols bgp peer UP1 neighbor 192.0.2.1",
		"set protocols bgp peer UP1 neighbor 192.0.2.2",
	}
	if strings.Join(statements, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(statements, "\n"), strings.Join(want, "\n"))
	}
}

func TestPrefixParametersAreKeyedPerPrefix(t *testing.T) {
	var statements []string
	for _, line := range []string{
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger",
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger prepend 2",
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger prepend 3",
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger med 50",
		"set protocols bgp peer UP1 export only-announce 198.51.100.0/24 prepend 1",
	} {
		parsed, err := Parse(line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		statements = config.Apply(statements, parsed.String())
	}

	want := []string{
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger",
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger prepend 3",
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger med 50",
		"set protocols bgp peer UP1 export only-announce 198.51.100.0/24 exact prepend 1",
	}
	if strings.Join(statements, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(statements, "\n"), strings.Join(want, "\n"))
	}

	deleted, err := Parse("delete protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger")
	if err != nil {
		t.Fatal(err)
	}
	if remaining := config.Remove(statements, deleted.String()); len(remaining) != 1 || remaining[0] != want[3] {
		t.Fatalf("deleting the entry must remove its parameters too, left %q", remaining)
	}
}

func TestHelpOffersPrefixParametersRightAfterThePrefix(t *testing.T) {
	help, err := Help("set protocols bgp peer UP1 export only-announce 203.0.113.0/24", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<cr>", "orlonger", "prepend", "med"} {
		if !strings.Contains(help, want) {
			t.Errorf("help is missing %q:\n%s", want, help)
		}
	}
	if dontHelp, _ := Help("set protocols bgp peer UP1 export dont-announce 203.0.113.0/24", nil); strings.Contains(dontHelp, "prepend") {
		t.Errorf("dont-announce must not offer prepend:\n%s", dontHelp)
	}

	words := strings.Fields("set protocols bgp peer UP1 export only-announce 203.0.113.0/24 p")
	if got := strings.Join(Complete(words, nil, nil), " "); got != "prefix-length-range prepend" {
		t.Fatalf("completion = %q", got)
	}
}

func TestParserCanonicalizesBooleansMatchTypesAndQuotes(t *testing.T) {
	cases := map[string]string{
		"set protocols bgp rpki":                                                                  "set protocols bgp rpki enable",
		"set protocols ospf redistribute static":                                                  "set protocols ospf redistribute static enable",
		"set protocols bgp peer UP1 import only-receive 45.10.0.0/22":                             "set protocols bgp peer UP1 import only-receive 45.10.0.0/22 exact",
		"set protocols bgp peer UP1 import only-receive 45.10.0.0/22 upto 24":                     "set protocols bgp peer UP1 import only-receive 45.10.0.0/22 upto /24",
		"set protocols bgp peer UP1 export dont-announce 2001:DB8::/32 prefix-length-range 40-48": "set protocols bgp peer UP1 export dont-announce 2001:db8::/32 prefix-length-range /40-/48",
		"set protocols bgp peer UP1 description upstream":                                         `set protocols bgp peer UP1 description "upstream"`,
		`set protocols bgp peer UP1 hook pre-export "if (proto = \"x\") then reject;"`:            `set protocols bgp peer UP1 hook pre-export "if (proto = \"x\") then reject;"`,
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 prepend 3":                "set protocols bgp peer UP1 export only-announce 203.0.113.0/24 exact prepend 3",
		"set protocols bgp peer UP1 export only-announce 203.0.113.0/24 upto 25 med 50":           "set protocols bgp peer UP1 export only-announce 203.0.113.0/24 upto /25 med 50",
		"set protocols bgp peer-group T import only-receive 192.0.2.0/24 orlonger local-pref 200": "set protocols bgp peer-group T import only-receive 192.0.2.0/24 orlonger local-pref 200",
		"set protocols bgp peer UP1 import dont-receive community 65000:666":                      "set protocols bgp peer UP1 import dont-receive community 65000:666",
		"set protocols bgp peer UP1 export dont-announce as-path 64496":                           "set protocols bgp peer UP1 export dont-announce as-path 64496",
	}
	for input, want := range cases {
		parsed, err := Parse(input)
		if err != nil {
			t.Errorf("%s: %v", input, err)
			continue
		}
		if parsed.String() != want {
			t.Errorf("%s\n got %s\nwant %s", input, parsed.String(), want)
		}
	}
}

func TestParserRejectsInvalidStatements(t *testing.T) {
	cases := map[string]string{
		"set protocols bgp peer UP1":                                                     "incomplete command",
		"set protocols bgp peer UP1 remote-ass 174":                                      "unknown input `remote-ass?'",
		"set protocols bgp asn 0":                                                        "invalid value `0?'",
		"set protocols bgp community local 142264:100":                                   "use a large community",
		"set routing-options static route 10.0.0.1/24 next-hop 192.0.2.1":                "host bits are set",
		"set routing-options static route 10.0.0.0/24 next-hop 2001:db8::1":              "different address families",
		"set protocols bgp peer UP1 import only-receive 10.0.0.0/24 upto /16":            "expected /24 to /32",
		"set protocols bgp peer UP1 import only-receive 10.0.0.1/32 longer":              "a /32 has no longer prefixes",
		"set protocols bgp peer UP1 session timers error-wait 300 60":                    "minimum is above the maximum",
		"set protocols bgp peer bad.name remote-as 174":                                  "invalid value `bad.name?'",
		"set protocols ospf area 0 interface ge-1-0 password \"too-long-pw\"":            "at most 8 characters",
		"set protocols ospfv3 area 0 interface ge-1-0 password \"x\"":                    "unknown input `password?'",
		"set protocols bgp peer UP1 import limit action explode":                         "expected warn, block, restart, disable",
		"set protocols bgp peer UP1 neighbor fe80::1":                                    "a link-local neighbor needs its interface, such as fe80::1%ge-1-0",
		"set protocols bgp peer UP1 neighbor fe80::1%ge@1":                               "expected an interface name after %",
		"set protocols bgp peer UP1 session tcp-ao key 1 algorithm hmac-sha224":          "expected hmac-md5, hmac-sha1, hmac-sha256",
		"set protocols bgp peer UP1 export only-announce 10.0.0.0/24 upto /16 prepend 2": "expected /24 to /32",
		"set protocols bgp peer UP1 export only-announce 10.0.0.0/24 prepend 11":         "invalid value `11?'",
		"set protocols bgp peer UP1 export dont-announce 10.0.0.0/24 prepend 2":          "unknown input `prepend?'",
		"set protocols bgp peer UP1 import dont-receive community 142264:1":              "use a large community",
	}
	for input, want := range cases {
		_, err := Parse(input)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want error containing %q", input, err, want)
		}
	}
}
