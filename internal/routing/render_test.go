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
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var goldenOneStatements = `
set routing-options router-id 198.15.25.1
set routing-options kernel source-address ipv4 198.15.25.1
set routing-options static route 10.255.0.0/24 next-hop 198.15.25.2
set routing-options static route 10.255.6.0/24 type blackhole
set protocols bgp asn 142264
set protocols bgp network 198.15.25.0/24
set protocols bgp network 2001:df6:ac40::/48
set protocols bgp community local 142264:100:1
set protocols bgp rpki enable
set protocols bgp peer-group TRANSIT import filter rpki enable
set protocols bgp peer-group TRANSIT import local-pref 100
set protocols bgp peer-group TRANSIT import community add 142264:1000:1
set protocols bgp peer-group TRANSIT import limit ipv4 1000000
set protocols bgp peer-group TRANSIT import limit action restart
set protocols bgp peer-group TRANSIT export prepend 1
set protocols bgp peer-group TRANSIT role local customer
set protocols bgp peer-group TRANSIT session timers hold 90
set protocols bgp peer-group TRANSIT session disable-after-error enable
set protocols bgp peer UPSTREAM1 peer-group TRANSIT
set protocols bgp peer UPSTREAM1 remote-as 174
set protocols bgp peer UPSTREAM1 neighbor 203.0.113.1
set protocols bgp peer UPSTREAM1 session password "secret"
set protocols bgp peer UPSTREAM1 session bfd enable
set protocols bgp peer UPSTREAM1 session timers keepalive 30
set protocols bgp peer UPSTREAM1 import dont-receive 192.0.2.0/24
set protocols bgp peer UPSTREAM1 import dont-receive 2001:db8::/32
set protocols bgp peer UPSTREAM1 import filter transit-asns disable
set protocols bfd interface ens16 interval 300
set protocols bfd interface ens16 multiplier 3
set protocols ospf area 0 interface lo passive enable
set protocols ospf area 0 interface ens16.100 network point-to-point
set protocols ospf area 0 interface ens16.100 cost 10
set protocols ospf area 0 interface ens16.100 bfd enable
set protocols ospf redistribute static enable
set protocols ospf redistribute static metric 20
set protocols ospfv3 area 0 interface lo passive enable
set protocols ospfv3 area 0 interface ens16.100 network point-to-point
`

var goldenOnePathvector = `
asn: 142264
router-id: 198.15.25.1
source4: 198.15.25.1
prefixes:
  - 198.15.25.0/24
  - 2001:df6:ac40::/48
local-communities:
  - "142264:100:1"
rpki-enable: true
default-route: false
kernel:
  accept4:
    - OSPF4
    - floofos_static4
global-config: |
  hostname "CORE-SKYTECH";
  protocol static floofos_static4 {
    ipv4;
    route 10.255.0.0/24 via 198.15.25.2;
    route 10.255.6.0/24 blackhole;
  }
  protocol bfd floofos_bfd {
    interface "ens16" {
      interval 300 ms;
      multiplier 3;
    };
  }
templates:
  TRANSIT:
    role: customer
    filter-rpki: true
    local-pref: 100
    add-on-import:
      - "142264:1000:1"
    import-limit4: 1000000
    import-limit-violation: restart
    prepends: 1
peers:
  UPSTREAM1:
    template: TRANSIT
    asn: 174
    neighbors:
      - 203.0.113.1
    password: "secret"
    bfd: true
    filter-transit-asns: false
    session-global: |
      disable after error on;
      authentication md5;
      hold time 90;
      keepalive time 30;
    pre-import-filter: |
      if net.type = NET_IP4 && net ~ [ 192.0.2.0/24 ] then _reject("dont-receive");
      if net.type = NET_IP6 && net ~ [ 2001:db8::/32 ] then _reject("dont-receive");
`

var goldenOneOSPF = `protocol ospf v2 OSPF4 {
  ipv4 {
    import all;
    export filter {
      if source = RTS_STATIC && proto = "floofos_static4" then {
        ospf_metric2 = 20;
        accept;
      }
      reject;
    };
  };
  area 0 {
    interface "lo" {
      stub yes;
    };
    interface "ens16.100" {
      type ptp;
      cost 10;
      bfd yes;
    };
  };
}

protocol ospf v3 OSPF6 {
  ipv6 {
    import all;
    export none;
  };
  area 0 {
    interface "lo" {
      stub yes;
    };
    interface "ens16.100" {
      type ptp;
    };
  };
}
`

var goldenTwoStatements = `
set routing-options router-id 10.99.12.1
set routing-options raw-config "log \"/tmp/lab/r1.log\" all;"
set protocols bgp asn 142264
set protocols bgp network 198.15.25.0/24
set protocols bgp rpki disable
set protocols bgp default-route disable
set protocols bgp peer-group CUSTOMER import filter rpki disable
set protocols bgp peer-group CUSTOMER import community add 142264:1:100
set protocols bgp peer-group UPSTREAM import filter rpki disable
set protocols bgp peer-group UPSTREAM import community remove-all 142264
set protocols bgp peer-group UPSTREAM export match-community 142264:1:100
set protocols bgp peer-group UPSTREAM export only-announce 198.15.25.0/24 exact
set protocols bgp peer-group UPSTREAM export only-announce 45.10.0.0/22 upto /24
set protocols bgp peer-group UPSTREAM export only-announce 2a0f:85c1:d36::/48 exact
set protocols bgp peer-group UPSTREAM export dont-announce 45.10.1.0/24 exact
set protocols bgp peer-group UPSTREAM export action-community local-as:peer-as:1 prepend 1
set protocols bgp peer-group UPSTREAM export action-community local-as:peer-as:2 prepend 2
set protocols bgp peer-group UPSTREAM export action-community local-as:peer-as:3 prepend 3
set protocols bgp peer-group UPSTREAM export action-community local-as:peer-as:9 reject
set protocols bgp peer-group UPSTREAM export action-community local-as:0:9 reject
set protocols bgp peer-group UPSTREAM export action-community local-as:peer-as:50 add-community peer-as:990
set protocols bgp peer CUST141000 peer-group CUSTOMER
set protocols bgp peer CUST141000 remote-as 141000
set protocols bgp peer CUST141000 neighbor 10.99.13.2
set protocols bgp peer CUST141000 neighbor fd00:13::2
set protocols bgp peer CUST141000 import only-receive 45.10.0.0/22 upto /24
set protocols bgp peer CUST141000 import only-receive 2a0f:85c1:d36::/48 exact
set protocols bgp peer CUST141000 import dont-receive 45.10.2.0/23 exact
set protocols bgp peer UP174 peer-group UPSTREAM
set protocols bgp peer UP174 remote-as 174
set protocols bgp peer UP174 neighbor 10.99.12.2
set protocols bgp peer UP174 neighbor fd00:12::2
`

var goldenTwoPathvector = `
asn: 142264
router-id: 10.99.12.1
prefixes:
  - 198.15.25.0/24
rpki-enable: false
default-route: false
global-config: |
  hostname "LAB-R1";
  log "/tmp/lab/r1.log" all;
templates:
  CUSTOMER:
    filter-rpki: false
    add-on-import:
      - "142264:1:100"
  UPSTREAM:
    filter-rpki: false
    remove-all-communities: 142264
    announce:
      - "142264:1:100"
peers:
  CUST141000:
    template: CUSTOMER
    asn: 141000
    neighbors:
      - 10.99.13.2
      - fd00:13::2
    pre-import-filter: |
      if net.type = NET_IP4 && net ~ [ 45.10.2.0/23 ] then _reject("dont-receive");
      if net.type = NET_IP4 && !(net ~ [ 45.10.0.0/22{22,24} ]) then _reject("only-receive");
      if net.type = NET_IP6 && !(net ~ [ 2a0f:85c1:d36::/48 ]) then _reject("only-receive");
  UP174:
    template: UPSTREAM
    asn: 174
    neighbors:
      - 10.99.12.2
      - fd00:12::2
    pre-export: |
      if net.type = NET_IP4 && net ~ [ 45.10.1.0/24 ] then reject;
      if net.type = NET_IP4 && !(net ~ [ 198.15.25.0/24, 45.10.0.0/22{22,24} ]) then reject;
      if net.type = NET_IP6 && !(net ~ [ 2a0f:85c1:d36::/48 ]) then reject;
      if (ASN, 174, 9) ~ bgp_large_community then reject;
      if (ASN, 0, 9) ~ bgp_large_community then reject;
      if (ASN, 174, 1) ~ bgp_large_community then bgp_path.prepend(ASN);
      if (ASN, 174, 2) ~ bgp_large_community then { bgp_path.prepend(ASN); bgp_path.prepend(ASN); }
      if (ASN, 174, 3) ~ bgp_large_community then { bgp_path.prepend(ASN); bgp_path.prepend(ASN); bgp_path.prepend(ASN); }
      if (ASN, 174, 50) ~ bgp_large_community then bgp_community.add((174, 990));
`

func statementLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return lines
}

func canonicalStatements(t *testing.T, text string) []string {
	t.Helper()
	var statements []string
	for _, line := range statementLines(text) {
		parsed, err := Parse(line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		statements = append(statements, parsed.String())
	}
	return statements
}

func renderStatements(t *testing.T, text, hostname string) *Rendered {
	t.Helper()
	built, errors := Build(canonicalStatements(t, text), hostname)
	if len(errors) > 0 {
		t.Fatalf("build: %v", errors)
	}
	rendered, err := Render(built)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	return rendered
}

func sameYAML(t *testing.T, got, want string) {
	t.Helper()
	var gotValue, wantValue interface{}
	if err := yaml.Unmarshal([]byte(got), &gotValue); err != nil {
		t.Fatalf("rendered YAML does not parse: %v\n%s", err, got)
	}
	if err := yaml.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("expected YAML does not parse: %v", err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("pathvector.yml differs\n--- got\n%s\n--- want\n%s", got, want)
	}
}

func TestGoldenExampleOneRendersPathvectorAndOSPF(t *testing.T) {
	rendered := renderStatements(t, goldenOneStatements, "CORE-SKYTECH")
	sameYAML(t, rendered.Pathvector, goldenOnePathvector)
	if rendered.OSPF != goldenOneOSPF {
		t.Fatalf("manual-floofos-ospf.conf differs\n--- got\n%s\n--- want\n%s", rendered.OSPF, goldenOneOSPF)
	}
}

func TestNeighborInterfaceZoneIsQuotedForBIRD(t *testing.T) {
	rendered := renderStatements(t, basePeer+"set protocols bgp peer UP1 neighbor fe80::1%ge-1-0.100\nset protocols bgp peer UP1 neighbor 169.254.0.1", "R1")
	var parsed struct {
		Peers map[string]struct {
			Neighbors []string `yaml:"neighbors"`
		} `yaml:"peers"`
	}
	if err := yaml.Unmarshal([]byte(rendered.Pathvector), &parsed); err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.1", "fe80::1%'ge-1-0.100'", "169.254.0.1"}
	if got := parsed.Peers["UP1"].Neighbors; !reflect.DeepEqual(got, want) {
		t.Fatalf("neighbors = %q, want %q", got, want)
	}
}

func TestBMPStationsRenderWithImportTables(t *testing.T) {
	rendered := renderStatements(t, basePeer+`
set protocols bgp peer-group TRANSIT import table enable
set protocols bgp peer UP1 peer-group TRANSIT
set routing-options bmp station collector address 2a01:4f8:10a:3c21::2
set routing-options bmp station collector port 45678
set routing-options bmp station collector monitoring pre-policy
set routing-options bmp station akvorado address 198.15.25.5
set routing-options bmp station akvorado port 10179
set routing-options bmp station akvorado local-address 192.0.2.1
set routing-options bmp station akvorado tx-buffer-limit 64
`, "R1")

	var parsed struct {
		GlobalConfig string `yaml:"global-config"`
		Templates    map[string]struct {
			ImportTable *bool `yaml:"import-table"`
		} `yaml:"templates"`
	}
	if err := yaml.Unmarshal([]byte(rendered.Pathvector), &parsed); err != nil {
		t.Fatal(err)
	}

	want := `protocol bmp floofos_bmp_akvorado {
  station address ip 198.15.25.5 port 10179;
  local address 192.0.2.1;
  system name "R1";
  system description "FloofOS";
  monitoring rib in post_policy;
  tx buffer limit 64;
}
protocol bmp floofos_bmp_collector {
  station address ip 2a01:4f8:10a:3c21::2 port 45678;
  system name "R1";
  system description "FloofOS";
  monitoring rib in pre_policy;
}
`
	if !strings.Contains(parsed.GlobalConfig, want) {
		t.Fatalf("global-config\n--- got\n%s--- want\n%s", parsed.GlobalConfig, want)
	}
	if table := parsed.Templates["TRANSIT"].ImportTable; table == nil || !*table {
		t.Fatalf("templates.TRANSIT.import-table = %v, want true", table)
	}
}

type renderedPeer struct {
	Prepends          *int   `yaml:"prepends"`
	PrependPath       []int  `yaml:"prepend-path"`
	PreExport         string `yaml:"pre-export"`
	PreImportFilter   string `yaml:"pre-import-filter"`
	PreImportAccept   string `yaml:"pre-import-accept"`
	RemovePrivateASNs *bool  `yaml:"remove-private-asns"`
}

func renderedPeers(t *testing.T, rendered *Rendered) map[string]renderedPeer {
	t.Helper()
	var parsed struct {
		Peers map[string]renderedPeer `yaml:"peers"`
	}
	if err := yaml.Unmarshal([]byte(rendered.Pathvector), &parsed); err != nil {
		t.Fatal(err)
	}
	return parsed.Peers
}

func TestExportCommunityRemovalRunsAfterActionCommunities(t *testing.T) {
	rendered := renderStatements(t, basePeer+
		"set protocols bgp peer UP1 export action-community local-as:peer-as:9 reject\n"+
		"set protocols bgp peer UP1 export community remove 65000:100\n"+
		"set protocols bgp peer UP1 export community remove 65000:1:2\n"+
		"set protocols bgp peer UP1 export community remove-all 65000", "R1")

	want := "if (ASN, 174, 9) ~ bgp_large_community then reject;\n" +
		"bgp_community.delete([ (65000, 100), (65000, *) ]);\n" +
		"bgp_large_community.delete([ (65000, 1, 2), (65000, *, *) ]);\n"
	if got := renderedPeers(t, rendered)["UP1"].PreExport; got != want {
		t.Fatalf("pre-export\n--- got\n%s--- want\n%s", got, want)
	}
}

func TestPrependsUseTheSessionLocalAS(t *testing.T) {
	rendered := renderStatements(t, basePeer+
		"set protocols bgp peer-group TRANSIT export prepend 2\n"+
		"set protocols bgp peer UP1 peer-group TRANSIT\n"+
		"set protocols bgp peer UP1 session local-as 64999\n"+
		"set protocols bgp peer UP1 export prepend-as 65100\n"+
		"set protocols bgp peer UP1 export action-community local-as:peer-as:1 prepend 1\n"+
		"set protocols bgp peer UP2 peer-group TRANSIT\n"+
		"set protocols bgp peer UP2 remote-as 3356\n"+
		"set protocols bgp peer UP2 neighbor 203.0.113.5", "R1")
	peers := renderedPeers(t, rendered)

	up1 := peers["UP1"]
	if up1.Prepends == nil || *up1.Prepends != 0 || !reflect.DeepEqual(up1.PrependPath, []int{64999, 64999, 65100}) {
		t.Fatalf("UP1 prepends %v, prepend-path %v", up1.Prepends, up1.PrependPath)
	}
	if !strings.Contains(up1.PreExport, "then bgp_path.prepend(64999);") {
		t.Fatalf("UP1 pre-export does not prepend the local AS:\n%s", up1.PreExport)
	}
	if up2 := peers["UP2"]; up2.Prepends != nil || up2.PrependPath != nil {
		t.Fatalf("UP2 must keep the peer-group prepends, got %v %v", up2.Prepends, up2.PrependPath)
	}
}

func TestPrivatePrependsAreNotStrippedByRemovePrivateAS(t *testing.T) {
	action := "set protocols bgp peer UP1 export action-community local-as:peer-as:3 prepend 2\n"

	private := renderedPeers(t, renderStatements(t, basePeer+action, "R1"))["UP1"]
	want := "remove_private_asns();\nif (ASN, 174, 3) ~ bgp_large_community then { bgp_path.prepend(ASN); bgp_path.prepend(ASN); }\n"
	if private.RemovePrivateASNs == nil || *private.RemovePrivateASNs || private.PreExport != want {
		t.Fatalf("private ASN: remove-private-asns %v, pre-export\n%s", private.RemovePrivateASNs, private.PreExport)
	}

	for name, text := range map[string]string{
		"public asn":    strings.Replace(basePeer, "asn 65000", "asn 142264", 1) + action,
		"removal off":   basePeer + "set protocols bgp peer UP1 export remove-private-as disable\n" + action,
		"public local":  basePeer + "set protocols bgp peer UP1 session local-as 142264\n" + action,
		"no prepending": basePeer + "set protocols bgp peer UP1 export action-community local-as:peer-as:9 reject\n",
	} {
		peer := renderedPeers(t, renderStatements(t, text, "R1"))["UP1"]
		if strings.Contains(peer.PreExport, "remove_private_asns();") || name != "removal off" && peer.RemovePrivateASNs != nil {
			t.Errorf("%s: unexpected early removal, remove-private-asns %v, pre-export\n%s", name, peer.RemovePrivateASNs, peer.PreExport)
		}
	}
}

func TestPrefixParametersRenderPerPrefixActions(t *testing.T) {
	rendered := renderStatements(t, basePeer+`
set protocols bgp peer-group TRANSIT export only-announce 198.51.100.0/24
set protocols bgp peer-group TRANSIT hook pre-import-accept "bgp_community.add((65000, 9));"
set protocols bgp peer UP1 peer-group TRANSIT
set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger prepend 3
set protocols bgp peer UP1 export only-announce 203.0.113.128/25 prepend 1
set protocols bgp peer UP1 export only-announce 203.0.113.0/24 orlonger med 50
set protocols bgp peer UP1 export dont-announce as-path 64496
set protocols bgp peer UP1 import only-receive 192.0.2.0/24 orlonger local-pref 150
set protocols bgp peer UP1 import only-receive 192.0.2.0/24 local-pref 200
set protocols bgp peer UP1 import dont-receive community 65000:666
set protocols bgp peer UP1 import dont-receive community 65000:1:2
set protocols bgp peer UP1 import dont-receive as-path 64496
set protocols bgp peer UP1 import dont-receive as-path 64497
`, "R1")
	peer := renderedPeers(t, rendered)["UP1"]

	export := "if bgp_path ~ [ 64496 ] then reject;\n" +
		"if net.type = NET_IP4 && !(net ~ [ 198.51.100.0/24, 203.0.113.0/24+, 203.0.113.128/25 ]) then reject;\n" +
		"if net.type = NET_IP6 then reject;\n" +
		"remove_private_asns();\n" +
		"if net.type = NET_IP4 && net ~ [ 203.0.113.128/25 ] then { bgp_path.prepend(ASN); }\n" +
		"else if net.type = NET_IP4 && net ~ [ 203.0.113.0/24+ ] then { bgp_path.prepend(ASN); bgp_path.prepend(ASN); bgp_path.prepend(ASN); }\n" +
		"if net.type = NET_IP4 && net ~ [ 203.0.113.0/24+ ] then bgp_med = 50;\n"
	importFilter := "if (65000, 666) ~ bgp_community then _reject(\"dont-receive community\");\n" +
		"if (65000, 1, 2) ~ bgp_large_community then _reject(\"dont-receive community\");\n" +
		"if bgp_path ~ [ 64496, 64497 ] then _reject(\"dont-receive as-path\");\n" +
		"if net.type = NET_IP4 && !(net ~ [ 192.0.2.0/24+, 192.0.2.0/24 ]) then _reject(\"only-receive\");\n" +
		"if net.type = NET_IP6 then _reject(\"only-receive\");\n"
	importAccept := "if net.type = NET_IP4 && net ~ [ 192.0.2.0/24 ] then bgp_local_pref = 200;\n" +
		"else if net.type = NET_IP4 && net ~ [ 192.0.2.0/24+ ] then bgp_local_pref = 150;\n" +
		"bgp_community.add((65000, 9));\n"

	for _, check := range []struct{ name, got, want string }{
		{"pre-export", peer.PreExport, export},
		{"pre-import-filter", peer.PreImportFilter, importFilter},
		{"pre-import-accept", peer.PreImportAccept, importAccept},
	} {
		if check.got != check.want {
			t.Errorf("%s\n--- got\n%s--- want\n%s", check.name, check.got, check.want)
		}
	}
	if peer.RemovePrivateASNs == nil || *peer.RemovePrivateASNs {
		t.Errorf("a private ASN with per-prefix prepends needs remove-private-asns false, got %v", peer.RemovePrivateASNs)
	}
	if strings.Contains(rendered.Pathvector, "TRANSIT:\n    pre-import-accept") {
		t.Errorf("pre-import-accept must be written per peer, not in the template:\n%s", rendered.Pathvector)
	}
}

func TestGoldenExampleTwoRendersMatchTypesAndActionCommunities(t *testing.T) {
	rendered := renderStatements(t, goldenTwoStatements, "LAB-R1")
	sameYAML(t, rendered.Pathvector, goldenTwoPathvector)
	if rendered.OSPF != "" {
		t.Fatalf("no OSPF statements but OSPF file rendered:\n%s", rendered.OSPF)
	}
}
