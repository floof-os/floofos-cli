/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package main

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/config"
)

var sweepPlaceholders = map[string]string{
	"<INT>":   "100",
	"<ASN>":   "65010",
	"<STR>":   "sweeptext",
	"<CIDR>":  "198.51.100.0/24",
	"<TAG>":   "65000:100",
	"<IP>":    "192.0.2.1",
	"<IPv4>":  "192.0.2.1",
	"<IPv6>":  "2001:db8::1",
	"<PROTO>": "static4",
	"<URL>":   "https://example.com/list",
	"<PATH>":  "/tmp/sweep",
	"<PFX>":   "198.51.100.0/24",
	"<TEXT>":  "sweep text with spaces",
	"<NET>":   "198.51.100.0/24",
	"<GW>":    "192.0.2.1",
	"<FLOAT>": "0.5",
}

var sweepEnumerations = map[string]string{
	"import-limit-violation":  "block",
	"receive-limit-violation": "block",
	"export-limit-violation":  "block",
	"role":                    "provider",
}

func sweepStatements(t *testing.T) []string {
	t.Helper()

	file, err := os.Open(filepath.Join("..", "..", "FloofOS_CLI_BGP.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	rows, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatal(err)
	}

	placeholder := regexp.MustCompile(`"?<[^>]+>"?`)
	var statements []string

	for _, row := range rows[1:] {
		spec := row[3]
		if strings.HasSuffix(spec, " ...") && strings.Contains(spec, "set bgp ha") {
			continue
		}

		statement := spec
		if strings.HasPrefix(statement, "...") {
			statement = "set bgp peer sweep" + strings.TrimPrefix(statement, "...")
		}
		statement = strings.Replace(statement, "set bgp peer <NAME>", "set bgp peer sweep", 1)
		statement = strings.Replace(statement, "set bgp policy <NAME>", "set bgp policy sweeppol", 1)
		statement = strings.Replace(statement, "policy <NAME>", "policy sweeppol", 1)

		enumeration := sweepEnumerations[row[2]]
		statement = placeholder.ReplaceAllStringFunc(statement, func(found string) string {
			if enumeration != "" {
				return enumeration
			}
			value := sweepPlaceholders[strings.Trim(found, `"`)]
			if strings.HasPrefix(found, `"`) {
				return `"` + value + `"`
			}
			return value
		})

		statements = append(statements, statement)
	}

	return statements
}

func newSweepConfig(t *testing.T) {
	t.Helper()

	initBGPConfig()
	bgpConfig.Global.ASN = 65000
	bgpConfig.Global.RouterID = "192.0.2.254"
	bgpConfig.Peers["sweep"] = &BGPPeer{ASN: 65009, Neighbors: []string{"192.0.2.9"}}
	bgpConfig.Templates["sweeppol"] = &BGPPeer{Description: "base"}
	resetHelpCache()
}

func TestEveryBGPCommandCanBeStagedAndDeleted(t *testing.T) {
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true

	statements := sweepStatements(t)
	if len(statements) < 240 {
		t.Fatalf("the sweep only found %d statements", len(statements))
	}

	for _, statement := range statements {
		newTestSession(t, nil)
		newSweepConfig(t)

		if message, ok := validateStatement(statement); !ok {
			t.Errorf("%s\n  rejected on set: %s", statement, message)
			continue
		}

		form, supported := deleteFormFor(statement)
		if !supported {
			t.Errorf("%s\n  has no delete form", statement)
			continue
		}

		configSession.Stage(statement)
		if count := configSession.Count(); count != 1 {
			t.Errorf("%s\n  staged as %d changes", statement, count)
		}

		if message, ok := validateStatement(form); !ok {
			t.Errorf("%s\n  delete form %q rejected before the commit: %s", statement, form, message)
			continue
		}

		configSession.Stage(form)
		if count := configSession.Count(); count != 0 {
			t.Errorf("%s\n  delete form %q left %d changes", statement, form, count)
		}

		newSweepConfig(t)
		captureOutput(func() { handleBGPCommand(config.Tokenize(strings.ReplaceAll(statement, `"`, ""))) })
		resetHelpCache()

		if message, ok := validateStatement(form); !ok {
			t.Errorf("%s\n  delete form %q rejected after the commit: %s", statement, form, message)
		}
	}
}

func TestDeletingKernelStaticIsAcceptedInEveryForm(t *testing.T) {
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true

	statement := "set bgp system kernel statics 198.51.100.0/24 192.0.2.1"

	for _, form := range []string{
		"delete bgp system kernel statics 198.51.100.0/24 192.0.2.1",
		"delete bgp system kernel statics 198.51.100.0/24",
		"delete bgp system kernel statics",
	} {
		newTestSession(t, []string{statement})
		newSweepConfig(t)
		captureOutput(func() { handleBGPCommand(strings.Fields(statement)) })
		resetHelpCache()

		if !stageConfigStatement(form) {
			t.Fatalf("%q was not treated as a configuration statement", form)
		}
		if count := configSession.Count(); count != 1 {
			t.Errorf("%q produced %d changes, want 1", form, count)
		}
	}
}

func TestKernelStaticNeedsPrefixAndGateway(t *testing.T) {
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true
	newSweepConfig(t)

	for _, statement := range []string{
		"set bgp system kernel statics 0.0.0.0 172.16.32.1",
		"set bgp system kernel statics 0.0.0.0/0 gateway",
	} {
		output := captureOutput(func() { handleBGPCommand(strings.Fields(statement)) })
		if !strings.HasPrefix(output, "Error:") {
			t.Errorf("%q printed %q, want an error", statement, output)
		}
		if bgpConfig.Global.Kernel != nil && len(bgpConfig.Global.Kernel.Statics) > 0 {
			t.Errorf("%q was stored: %v", statement, bgpConfig.Global.Kernel.Statics)
		}
	}

	captureOutput(func() { handleBGPCommand(strings.Fields("set bgp system kernel statics 0.0.0.0/0 172.16.32.1")) })
	if bgpConfig.Global.Kernel == nil || bgpConfig.Global.Kernel.Statics["0.0.0.0/0"] != "172.16.32.1" {
		t.Errorf("a valid static was not stored: %+v", bgpConfig.Global.Kernel)
	}

	captureOutput(func() { handleBGPCommand(strings.Fields("set bgp system kernel statics 2001:db8::/32 fe80::1%ge-1-0")) })
	if bgpConfig.Global.Kernel.Statics["2001:db8::/32"] != "fe80::1%ge-1-0" {
		t.Errorf("a next hop with an interface suffix was not stored: %+v", bgpConfig.Global.Kernel.Statics)
	}
}

func TestIncompleteBGPStatementsAreStillRefused(t *testing.T) {
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true
	newSweepConfig(t)

	for _, statement := range []string{
		"delete bgp",
		"delete bgp peer",
		"delete bgp system",
		"set bgp",
		"set bgp peer sweep route",
		"set bgp system kernel statics 198.51.100.0/24",
		"set bgp peer sweep route as-prefs 65010",
	} {
		if _, ok := validateStatement(statement); ok {
			t.Errorf("%q was accepted", statement)
		}
	}
}

func TestEmptyBGPSectionsNeverReachPathvectorAsNull(t *testing.T) {
	previous := bgpConfig
	previousFrozen := bgpStateFrozen
	t.Cleanup(func() { bgpConfig = previous; bgpStateFrozen = previousFrozen; resetHelpCache() })
	bgpStateFrozen = true
	newSweepConfig(t)

	captureOutput(func() {
		handleBGPCommand(strings.Fields("set bgp system kernel statics 198.51.100.0/24 192.0.2.1"))
		handleBGPCommand(strings.Fields("delete bgp system kernel statics 198.51.100.0/24"))
		handleBGPCommand(strings.Fields("delete bgp policy sweeppol description"))
	})
	bgpConfig.Templates["sweeppol"] = &BGPPeer{}
	bgpConfig.Peers["empty"] = &BGPPeer{}

	rendered, err := generatePathvectorYAML()
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(rendered, "kernel:") {
		t.Errorf("an empty kernel section was rendered:\n%s", rendered)
	}
	for _, wanted := range []string{"  sweeppol: {}\n", "  empty: {}\n"} {
		if !strings.Contains(rendered, wanted) {
			t.Errorf("rendered YAML is missing %q:\n%s", wanted, rendered)
		}
	}
}
