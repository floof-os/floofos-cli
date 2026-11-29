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
	"testing"
)

func checkStatements(t *testing.T, text string) *Report {
	t.Helper()
	built, errors := Build(canonicalStatements(t, text), "R1")
	if len(errors) > 0 {
		t.Fatalf("build: %v", errors)
	}
	return built.Check([]string{"lo", "ge-1-0", "ge-1-1"})
}

const basePeer = `
set routing-options router-id 192.0.2.1
set protocols bgp asn 65000
set protocols bgp peer UP1 remote-as 174
set protocols bgp peer UP1 neighbor 203.0.113.1
`

func TestGoldenExamplesPassTheCommitCheck(t *testing.T) {
	for name, text := range map[string]string{"golden 1": goldenOneStatements, "golden 2": goldenTwoStatements} {
		report := checkStatements(t, text)
		if len(report.Errors) > 0 {
			t.Errorf("%s: unexpected errors %v", name, report.Errors)
		}
	}
}

func TestCommitCheckReportsErrors(t *testing.T) {
	ibgp := strings.Replace(basePeer, "remote-as 174", "remote-as 65000", 1)
	cases := []struct {
		name       string
		statements string
		want       string
	}{
		{"router-id", "set protocols bgp asn 65000", "routing-options router-id is required"},
		{"asn", "set routing-options router-id 192.0.2.1\nset protocols bgp peer UP1 remote-as 174\nset protocols bgp peer UP1 neighbor 203.0.113.1", "protocols bgp asn is required"},
		{"remote-as", "set routing-options router-id 192.0.2.1\nset protocols bgp asn 65000\nset protocols bgp peer UP1 neighbor 203.0.113.1", "peer UP1: remote-as is required"},
		{"neighbor", "set routing-options router-id 192.0.2.1\nset protocols bgp asn 65000\nset protocols bgp peer UP1 remote-as 174", "at least one neighbor"},
		{"missing group", basePeer + "set protocols bgp peer UP1 peer-group NOPE", "peer-group NOPE does not exist"},
		{"sanitize", basePeer + "set protocols bgp peer up-1 remote-as 175\nset protocols bgp peer up-1 neighbor 203.0.113.9\nset protocols bgp peer UP-1 remote-as 176\nset protocols bgp peer UP-1 neighbor 203.0.113.10", "both become UP1"},
		{"rpki", basePeer + "set protocols bgp rpki disable", "import filter rpki needs protocols bgp rpki enable"},
		{"irr", basePeer + "set protocols bgp peer UP1 import filter irr enable", "import filter irr needs import as-set name"},
		{"irr match", basePeer + "set protocols bgp peer UP1 import filter irr enable\nset protocols bgp peer UP1 import as-set name AS-UP\nset protocols bgp peer UP1 import only-receive 10.0.0.0/8 orlonger", "needs import filter irr disable"},
		{"as-set filter", basePeer + "set protocols bgp peer UP1 import filter as-set enable", "import filter as-set needs import as-set member"},
		{"optimizer", basePeer + "set protocols bgp peer UP1 import default-local-pref 50\nset protocols bgp peer UP1 optimizer optimize-inbound enable", "cannot be combined with optimizer optimize-inbound"},
		{"standard action", strings.Replace(basePeer, "asn 65000", "asn 142264", 1) + "set protocols bgp peer UP1 export action-community local-as:9 reject", "too large for a standard community"},
		{"export default", basePeer + "set protocols bgp default-route disable\nset protocols bgp peer UP1 export default-route enable", "export default-route needs protocols bgp default-route enable"},
		{"md5", basePeer + "set protocols bgp peer UP1 session authentication md5", "authentication md5 needs session password"},
		{"ao password", basePeer + "set protocols bgp peer UP1 session authentication ao\nset protocols bgp peer UP1 session password \"x\"", "cannot be combined with session password"},
		{"ao key", basePeer + "set protocols bgp peer UP1 session authentication ao", "needs a session tcp-ao key"},
		{"send-hold", basePeer + "set protocols bgp peer UP1 session timers hold 90\nset protocols bgp peer UP1 session timers send-hold 30", "send-hold must be 0 or at least the hold time"},
		{"strict role", basePeer + "set protocols bgp peer UP1 role strict-mode enable", "role strict-mode needs role local"},
		{"multihop direct", basePeer + "set protocols bgp peer UP1 session multihop enable\nset protocols bgp peer UP1 session direct enable", "cannot both be enabled"},
		{"blocklist", basePeer + "set protocols bgp blocklist entry 10.0.0.0/8\nset protocols bgp blocklist entry 2001:db8::/32", "mixes IPv4 and IPv6"},
		{"static none", "set routing-options router-id 192.0.2.1\nset routing-options static route 10.0.0.0/8 preference 10", "has no destination"},
		{"static mixed", "set routing-options router-id 192.0.2.1\nset routing-options static route 10.0.0.0/8 next-hop 192.0.2.9\nset routing-options static route 10.0.0.0/8 type blackhole", "mixes next-hop and type"},
		{"onlink", "set routing-options router-id 192.0.2.1\nset routing-options static route 10.0.0.0/8 next-hop 192.0.2.9 onlink enable", "onlink needs next-hop interface"},
		{"bfd multihop", "set routing-options router-id 192.0.2.1\nset protocols bfd neighbor 192.0.2.9 multihop enable", "multihop needs local-address"},
		{"backbone stub", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 type stub\nset protocols ospf area 0 interface lo", "the backbone area cannot be stub"},
		{"default-nssa", "set routing-options router-id 192.0.2.1\nset protocols ospf area 1 type nssa\nset protocols ospf area 1 default-nssa enable", "default-nssa needs type nssa and summary enable"},
		{"translator", "set routing-options router-id 192.0.2.1\nset protocols ospf area 1 translator enable", "translator is only for type nssa"},
		{"vlink backbone", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 virtual-link 192.0.2.7", "cannot be configured in the backbone area"},
		{"area twice", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface lo\nset protocols ospf area 0.0.0.0 interface ge-1-0", "are the same area"},
		{"interface twice", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface ge-1-0\nset protocols ospf area 1 interface ge-1-0", "is already in area 0"},
		{"v3 simple", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 area 0 interface ge-1-0 authentication simple", "authentication simple is OSPFv2 only"},
		{"key auth", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface ge-1-0 key 1 secret \"abc\"", "key needs authentication cryptographic"},
		{"ecmp limit", "set routing-options router-id 192.0.2.1\nset protocols ospf ecmp-limit 4\nset protocols ospf area 0 interface lo", "ecmp-limit 4 needs ecmp enable"},
		{"v3 neighbor", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 area 0 interface ge-1-0 neighbor 2001:db8::5", "must be link-local"},
		{"redistribute default", "set routing-options router-id 192.0.2.1\nset protocols ospf redistribute default-route enable\nset protocols ospf area 0 interface lo", "redistribute default-route needs protocols bgp default-route enable"},
		{"raw names", "set routing-options router-id 192.0.2.1\nset routing-options raw-config \"protocol static floofos_static4 { ipv4; }\"", "floofos_static4 is a name used by FloofOS or Pathvector"},
		{"ao keys without ao", basePeer + "set protocols bgp peer UP1 session tcp-ao key 1 secret \"x\"", "session tcp-ao key needs session authentication ao"},
		{"ao keys with password", basePeer + "set protocols bgp peer UP1 session password \"x\"\nset protocols bgp peer UP1 session tcp-ao key 1 secret \"x\"", "session tcp-ao key needs session authentication ao"},
		{"ao secret", basePeer + "set protocols bgp peer UP1 session authentication ao\nset protocols bgp peer UP1 session tcp-ao key 1 algorithm hmac-sha256", "session tcp-ao key 1 needs a secret"},
		{"ao same id", basePeer + "set protocols bgp peer UP1 session authentication ao\nset protocols bgp peer UP1 session tcp-ao key 1 secret \"a\"\nset protocols bgp peer UP1 session tcp-ao key 2 secret \"b\"\nset protocols bgp peer UP1 session tcp-ao key 2 send-id 1", "keys 1 and 2 use the same send-id 1"},
		{"ao preferred deprecated", basePeer + "set protocols bgp peer UP1 session authentication ao\nset protocols bgp peer UP1 session tcp-ao key 1 secret \"a\"\nset protocols bgp peer UP1 session tcp-ao key 1 preferred enable\nset protocols bgp peer UP1 session tcp-ao key 1 deprecated enable", "cannot be both preferred and deprecated"},
		{"rs-client ibgp", ibgp + "set protocols bgp peer UP1 role route-server-client enable", "role route-server-client is for eBGP peers"},
		{"rr-client ebgp", basePeer + "set protocols bgp peer UP1 role route-reflector-client enable", "role route-reflector-client is for iBGP peers"},
		{"role ibgp", ibgp + "set protocols bgp peer UP1 role local customer", "role local cannot be used on an iBGP peer"},
		{"confederation", basePeer + "set protocols bgp peer UP1 role confederation-member enable", "role confederation-member needs role confederation"},
		{"llgr", basePeer + "set protocols bgp peer UP1 capability graceful-restart disable\nset protocols bgp peer UP1 capability long-lived-graceful-restart enable", "needs capability graceful-restart enable or aware"},
		{"as4", strings.Replace(basePeer, "remote-as 174", "remote-as 4200000001", 1) + "set protocols bgp peer UP1 capability as4 disable", "needs capability as4 and capability advertise-capabilities enabled"},
		{"ibgp bfd", ibgp + "set protocols bgp peer UP1 session bfd enable", "session bfd on a multihop session needs session local-address ipv4 (iBGP sessions are multihop"},
		{"multihop check-link", basePeer + "set protocols bgp peer UP1 session multihop enable\nset protocols bgp peer UP1 session check-link enable", "session check-link cannot be used on a multihop session"},
		{"ibgp link-local", ibgp + "set protocols bgp peer UP1 neighbor fe80::2%ge-1-0", "neighbor fe80::2%ge-1-0 is link-local and cannot be used on a multihop session"},
		{"strict-bind", basePeer + "set protocols bgp peer UP1 session strict-bind enable", "session strict-bind needs session local-address ipv4"},
		{"bfd interface multihop", "set routing-options router-id 192.0.2.1\nset protocols bfd neighbor 192.0.2.9 multihop enable\nset protocols bfd neighbor 192.0.2.9 local-address 192.0.2.1\nset protocols bfd neighbor 192.0.2.9 interface ge-1-0", "interface cannot be combined with multihop"},
		{"ospf no area", "set routing-options router-id 192.0.2.1\nset protocols ospf ecmp enable", "protocols ospf: at least one area is required"},
		{"summary normal", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface lo\nset protocols ospf area 1 summary enable", "summary is only for type stub or nssa"},
		{"asbr stub", "set routing-options router-id 192.0.2.1\nset protocols ospf redistribute bgp enable\nset protocols ospf area 1 type stub\nset protocols ospf area 1 interface lo", "the only area 1 is stub"},
		{"vlink single area", "set routing-options router-id 192.0.2.1\nset protocols ospf area 1 virtual-link 192.0.2.7", "a virtual link needs more than one area"},
		{"v3 instance-id", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 area 0 interface ge-1-0 instance-id 64", "instance-id 64 is outside 0-31"},
		{"v3 protocol instance-id", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 instance-id 40\nset protocols ospfv3 area 0 interface ge-1-0", "instance-id 40 is outside 0-31"},
		{"v3 keyed", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 area 0 interface ge-1-0 authentication cryptographic\nset protocols ospfv3 area 0 interface ge-1-0 key 1 secret \"abc\"\nset protocols ospfv3 area 0 interface ge-1-0 key 1 algorithm keyed-md5", "algorithm keyed-md5 is OSPFv2 only"},
		{"nssa-range hidden tag", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface lo\nset protocols ospf area 1 type nssa\nset protocols ospf area 1 nssa-range 10.0.0.0/8 hidden enable\nset protocols ospf area 1 nssa-range 10.0.0.0/8 tag 5", "nssa-range 10.0.0.0/8 cannot be both hidden and tagged"},
		{"export default implicit", basePeer + "set protocols bgp peer UP1 export default-route enable", "export default-route needs protocols bgp default-route enable"},
		{"ospf table", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 table master4\nset protocols ospfv3 area 0 interface ge-1-0", "table master4 holds the other address family"},
		{"range family", "set routing-options router-id 192.0.2.1\nset protocols ospfv3 area 0 interface ge-1-0\nset protocols ospfv3 area 0 range 192.0.2.0/24", "range 192.0.2.0/24 is not an IPv6 prefix"},
		{"stubnet family", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface ge-1-0\nset protocols ospf area 0 stubnet 2001:db8::/32", "stubnet 2001:db8::/32 is not an IPv4 prefix"},
		{"v2 neighbor", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface ge-1-0 neighbor 2001:db8::5", "OSPFv2 neighbor 2001:db8::5 must be an IPv4 address"},
		{"metric-type 1", "set routing-options router-id 192.0.2.1\nset protocols ospf redistribute static enable\nset protocols ospf redistribute static metric-type 1\nset protocols ospf area 0 interface lo", "redistribute static metric-type 1 needs redistribute static metric"},
		{"irr local-pref", basePeer + "set protocols bgp peer UP1 import filter irr enable\nset protocols bgp peer UP1 import as-set name AS-UP\nset protocols bgp peer UP1 import only-receive 10.0.0.0/8 orlonger local-pref 200", "import only-receive 10.0.0.0/8 orlonger needs import filter irr disable"},
		{"bmp address", basePeer + "set routing-options bmp station NMS port 5000", "routing-options bmp station NMS: address is required"},
		{"bmp port", basePeer + "set routing-options bmp station NMS address 192.0.2.50", "routing-options bmp station NMS: port is required"},
		{"bmp family", basePeer + "set routing-options bmp station NMS address 2001:db8::50\nset routing-options bmp station NMS port 5000\nset routing-options bmp station NMS local-address 192.0.2.1", "local-address 192.0.2.1 and address 2001:db8::50 are different address families"},
	}

	for _, entry := range cases {
		report := checkStatements(t, entry.statements)
		if !anyContains(report.Errors, entry.want) {
			t.Errorf("%s: errors %v, want one containing %q", entry.name, report.Errors, entry.want)
		}
	}
}

func TestCommitCheckAcceptsValidSessionSetups(t *testing.T) {
	ibgp := strings.Replace(basePeer, "remote-as 174", "remote-as 65000", 1)
	routerID := "set routing-options router-id 192.0.2.1\n"
	for name, text := range map[string]string{
		"ibgp direct bfd":    ibgp + "set protocols bgp peer UP1 session direct enable\nset protocols bgp peer UP1 session bfd enable",
		"ibgp loopback bfd":  ibgp + "set protocols bgp peer UP1 session local-address ipv4 192.0.2.1\nset protocols bgp peer UP1 session bfd enable",
		"ibgp rr-client":     ibgp + "set protocols bgp peer UP1 role route-reflector-client enable",
		"link-local ebgp":    basePeer + "set protocols bgp peer UP1 neighbor fe80::1%ge-1-0\nset protocols bgp peer UP1 session local-address ipv4 192.0.2.1\nset protocols bgp peer UP1 session strict-bind enable",
		"169.254 neighbor":   basePeer + "set protocols bgp peer UP1 neighbor 169.254.0.1\nset protocols bgp peer UP1 session multihop enable",
		"tcp-ao rollover":    basePeer + "set protocols bgp peer UP1 session authentication ao\nset protocols bgp peer UP1 session tcp-ao key 1 secret \"a\"\nset protocols bgp peer UP1 session tcp-ao key 1 deprecated enable\nset protocols bgp peer UP1 session tcp-ao key 2 secret \"b\"\nset protocols bgp peer UP1 session tcp-ao key 2 preferred enable",
		"ospfv3 rfc5838 off": routerID + "set protocols ospfv3 rfc5838 disable\nset protocols ospfv3 area 0 interface ge-1-0 instance-id 64",
		"ospfv3 hmac":        routerID + "set protocols ospfv3 area 0 interface ge-1-0 authentication cryptographic\nset protocols ospfv3 area 0 interface ge-1-0 key 1 secret \"abc\"\nset protocols ospfv3 area 0 interface ge-1-0 key 1 algorithm hmac-sha256",
		"stub area export":   routerID + "set protocols ospf redistribute bgp enable\nset protocols ospf area 0 interface lo\nset protocols ospf area 1 type stub\nset protocols ospf area 1 interface ge-1-0",
		"stub summary":       routerID + "set protocols ospf area 0 interface lo\nset protocols ospf area 1 type stub\nset protocols ospf area 1 summary enable\nset protocols ospf area 1 interface ge-1-0",
		"metric-type 1":      routerID + "set protocols ospf redistribute static enable\nset protocols ospf redistribute static metric 20\nset protocols ospf redistribute static metric-type 1\nset protocols ospf area 0 interface lo",
		"ospfv3 range":       routerID + "set protocols ospfv3 table master6\nset protocols ospfv3 area 0 interface ge-1-0\nset protocols ospfv3 area 0 range 2001:db8::/32",
	} {
		if report := checkStatements(t, text); len(report.Errors) > 0 {
			t.Errorf("%s: unexpected errors %v", name, report.Errors)
		}
	}
}

func TestCommitCheckReportsWarnings(t *testing.T) {
	cases := []struct {
		name       string
		statements string
		want       string
	}{
		{"list replace", basePeer + "set protocols bgp peer-group TRANSIT import community add 65000:1\nset protocols bgp peer UP1 peer-group TRANSIT\nset protocols bgp peer UP1 import community add 65000:2", `"import community add" replaces the list from peer-group TRANSIT`},
		{"action replace", basePeer + "set protocols bgp peer-group TRANSIT export action-community local-as:peer-as:9 reject\nset protocols bgp peer UP1 peer-group TRANSIT\nset protocols bgp peer UP1 export action-community local-as:peer-as:1 prepend 1", `"export action-community" replaces the list`},
		{"bogon", basePeer + "set protocols bgp bogon asn 64512..65534", "bogon asn replaces the whole built-in Pathvector list"},
		{"receive-limit", basePeer + "set protocols bgp peer UP1 import receive-limit ipv4 1000", "has no effect without protocols bgp keep-filtered enable"},
		{"dual next-hop", basePeer + "set protocols bgp peer UP1 neighbor 2001:db8::1\nset protocols bgp peer UP1 import next-hop 192.0.2.5", "import next-hop applies to the IPv4 and the IPv6 neighbors"},
		{"dual list", basePeer + "set protocols bgp peer UP1 neighbor 2001:db8::1\nset protocols bgp peer UP1 import only-receive 10.0.0.0/8", "lists one address family only"},
		{"leak", basePeer + "set protocols bgp peer UP1 export all enable\nset protocols bgp peer UP1 export only-announce 10.0.0.0/8", "route leak risk"},
		{"reject wins", basePeer + "set protocols bgp peer UP1 export action-community local-as:peer-as:9 reject\nset protocols bgp peer UP1 export action-community local-as:peer-as:9 prepend 2", "reject wins"},
		{"default route", basePeer + "set protocols bgp default-route enable\nset protocols bgp accept-default enable", "can take over the default from BGP"},
		{"default static", basePeer + "set protocols bgp default-route enable\nset routing-options static route 0.0.0.0/0 next-hop 192.0.2.9", "can take over the default from a static route"},
		{"leak prepend", basePeer + "set protocols bgp peer UP1 export all enable\nset protocols bgp peer UP1 export only-announce 10.0.0.0/8 prepend 2", "route leak risk"},
		{"prefix replace", basePeer + "set protocols bgp peer-group TRANSIT export only-announce 10.0.0.0/8 prepend 2\nset protocols bgp peer UP1 peer-group TRANSIT\nset protocols bgp peer UP1 export only-announce 172.16.0.0/12 prepend 1", `"export only-announce prepend" replaces the list from peer-group TRANSIT`},
		{"dual prefix list", basePeer + "set protocols bgp peer UP1 neighbor 2001:db8::1\nset protocols bgp peer UP1 export only-announce 10.0.0.0/8 med 50", "export only-announce lists one address family only"},
		{"redistribute bgp", "set routing-options router-id 192.0.2.1\nset protocols ospf redistribute bgp enable\nset protocols ospf area 0 interface lo", "redistribute bgp without match-community"},
		{"redistribute kernel", "set routing-options router-id 192.0.2.1\nset protocols ospf redistribute kernel enable\nset protocols ospf area 0 interface lo", "without routing-options kernel learn enable"},
		{"hello", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface ge-1-0 authentication cryptographic\nset protocols ospf area 0 interface ge-1-0 key 1 secret \"abc\"\nset protocols ospf area 0 interface ge-1-0 hello 2", "hello 2 is below 5"},
		{"missing interface", "set routing-options router-id 192.0.2.1\nset protocols ospf area 0 interface ge-9-0", "does not exist in the dataplane namespace yet"},
		{"bmp pre-policy", basePeer + "set routing-options bmp station NMS address 192.0.2.50\nset routing-options bmp station NMS port 5000\nset routing-options bmp station NMS monitoring pre-policy", "no BGP peer has import table enable"},
	}

	for _, entry := range cases {
		report := checkStatements(t, entry.statements)
		if !anyContains(report.Warnings, entry.want) {
			t.Errorf("%s: warnings %v, want one containing %q", entry.name, report.Warnings, entry.want)
		}
	}
}

func TestCommitCheckStaysQuietWhenTheDefaultRouteIsSafe(t *testing.T) {
	for name, text := range map[string]string{
		"default disabled": basePeer + "set protocols bgp accept-default enable\nset routing-options static route 0.0.0.0/0 next-hop 192.0.2.9",
		"static wins":      basePeer + "set protocols bgp default-route enable\nset routing-options static route 0.0.0.0/0 next-hop 192.0.2.9\nset routing-options static route 0.0.0.0/0 preference 250",
	} {
		if report := checkStatements(t, text); anyContains(report.Warnings, "default-route is enabled") {
			t.Errorf("%s: unexpected warnings %v", name, report.Warnings)
		}
	}
}

func TestBMPPrePolicyIsQuietWithAnImportTable(t *testing.T) {
	report := checkStatements(t, basePeer+
		"set protocols bgp peer-group TRANSIT import table enable\n"+
		"set protocols bgp peer UP1 peer-group TRANSIT\n"+
		"set routing-options bmp station NMS address 192.0.2.50\n"+
		"set routing-options bmp station NMS port 5000\n"+
		"set routing-options bmp station NMS monitoring pre-policy\n"+
		"set routing-options bmp station NMS monitoring post-policy")
	if len(report.Errors) > 0 || anyContains(report.Warnings, "import table") {
		t.Fatalf("errors %v, warnings %v", report.Errors, report.Warnings)
	}
}

func anyContains(messages []string, want string) bool {
	for _, message := range messages {
		if strings.Contains(message, want) {
			return true
		}
	}
	return false
}

func TestEffectiveShowsTheSourceOfEveryValue(t *testing.T) {
	built, errors := Build(canonicalStatements(t, goldenOneStatements), "CORE-SKYTECH")
	if len(errors) > 0 {
		t.Fatal(errors)
	}

	lines := built.EffectiveLines("UPSTREAM1")
	want := map[string][2]string{
		"import local-pref":          {"100", "peer-group TRANSIT"},
		"import filter transit-asns": {"disable", "peer"},
		"import filter rpki":         {"enable", "peer-group TRANSIT"},
		"session timers hold":        {"90", "peer-group TRANSIT"},
		"session timers keepalive":   {"30", "peer"},
		"export remove-private-as":   {"enable", "default"},
		"session authentication":     {"md5", "automatic (session password)"},
		"remote-as":                  {"174", "peer"},
		"import dont-receive":        {"192.0.2.0/24 exact", "peer"},
	}

	found := map[string]EffectiveLine{}
	for _, line := range lines {
		if _, seen := found[line.Key]; !seen {
			found[line.Key] = line
		}
	}

	for key, expected := range want {
		line, ok := found[key]
		if !ok {
			t.Errorf("%s missing from effective output", key)
			continue
		}
		if line.Value != expected[0] || line.Source != expected[1] {
			t.Errorf("%s: got %q from %q, want %q from %q", key, line.Value, line.Source, expected[0], expected[1])
		}
	}
}
