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
	"strings"
	"testing"
)

func TestValidateStatementAcceptsRealConfiguration(t *testing.T) {
	for _, statement := range []string{
		"set protocols bgp asn 64512",
		"set routing-options router-id 10.0.0.1",
		"set protocols bgp peer transit-a remote-as 65000",
		"set protocols bgp peer transit-a neighbor 192.0.2.1",
		"set protocols bgp network 192.0.2.0/24",
		"set system logging routing enable",
		"set security firewall enable",
		"set security fail2ban maxretry 5",
		"set security rate-limit ssh 10",
		"set service ssh port 2222",
		"set system time-zone Asia/Jakarta",
		"set hostname CORE-ROUTER-JKT",
		"delete protocols bgp peer transit-a",
		"set interface xe0 ip address 192.0.2.1/30",
		"set acl-plugin interface xe0 input acl 1",
	} {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("validateStatement(%q) rejected it: %s", statement, message)
		}
	}
}

func TestValidateStatementRejectsUnknownKeywords(t *testing.T) {
	cases := map[string]string{
		"set protocols bgp peer transit-a remote-ass 65000": "remote-ass",
		"set security firewal enable":                       "firewal",
		"set service ssh prt 2222":                          "prt",
		"set routing-options rooter-id 10.0.0.1":            "rooter-id",
		"set system logging routing maybe":                  "maybe",
	}

	for statement, badToken := range cases {
		message, ok := validateStatement(statement)
		if ok {
			t.Errorf("validateStatement(%q) accepted an unknown keyword", statement)
			continue
		}
		if !strings.Contains(message, badToken) {
			t.Errorf("validateStatement(%q) = %q, expected it to name %q", statement, message, badToken)
		}
	}
}

func TestStagingRejectsInvalidStatements(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512"})

	output := captureOutput(func() {
		stageConfigStatement("set protocols bgp peer transit-a remote-ass 65000")
	})

	if !strings.Contains(output, "remote-ass") {
		t.Fatalf("expected an unknown-input message, got %q", output)
	}
	if configSession.Count() != 0 {
		t.Fatalf("an invalid statement must not reach the candidate, count = %d", configSession.Count())
	}
}

func TestStagingAcceptsValidStatements(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512"})

	output := captureOutput(func() {
		stageConfigStatement("set protocols bgp peer transit-a remote-as 65000")
	})

	if strings.TrimSpace(output) != "" {
		t.Fatalf("staging a valid statement must be silent, got %q", output)
	}
	if configSession.Count() != 1 {
		t.Fatalf("expected the statement to be staged, count = %d", configSession.Count())
	}
}

func TestSuppressPagerKeepsLongHelpOutOfTheReader(t *testing.T) {
	previous := suppressPager
	suppressPager = true
	defer func() { suppressPager = previous }()

	output := captureOutput(func() { printWithPager(strings.Repeat("line\n", 200)) })

	if strings.Contains(output, "-- more --") {
		t.Fatal("the pager must not prompt while a statement is being validated")
	}
	if strings.Count(output, "line") != 200 {
		t.Fatalf("suppressed pager must print everything, got %d lines", strings.Count(output, "line"))
	}
}

func TestValidateStatementRejectsIncompleteCommands(t *testing.T) {
	for _, statement := range []string{
		"set protocols bgp",
		"set routing-options",
		"set security",
		"set security firewall",
		"set service ssh",
		"set protocols bgp peer",
		"set protocols bgp peer transit-a",
		"set protocols bgp peer transit-a session",
		"set system logging routing",
		"delete user",
		"set system",
	} {
		message, ok := validateStatement(statement)
		if ok {
			t.Errorf("validateStatement(%q) accepted an incomplete command", statement)
			continue
		}
		if !strings.Contains(message, "incomplete") {
			t.Errorf("validateStatement(%q) = %q, expected an incomplete-command error", statement, message)
		}
	}
}

func TestValidateStatementAcceptsCompleteCommands(t *testing.T) {
	for _, statement := range []string{
		"set routing-options kernel merge-paths",
		"set routing-options kernel merge-paths disable",
		"set routing-options kernel table 100",
		"set protocols bgp peer transit-a shutdown",
		"delete protocols bgp peer transit-a",
		"delete protocols bgp",
		"delete user bob",
		"delete security firewall rule web",
		"set service ssh root-login enable",
	} {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("validateStatement(%q) rejected a complete command: %s", statement, message)
		}
	}
}

func TestIncompleteDeleteNeverReachesTheCandidate(t *testing.T) {
	newTestSession(t, []string{
		"set protocols bgp asn 64512",
		"set protocols bgp peer transit-a remote-as 65000",
		`create user bob password "$6$abc"`,
	})

	captureOutput(func() { stageConfigStatement("delete user") })
	if configSession.Count() != 0 {
		t.Fatalf("delete user wiped %d statements from the candidate", configSession.Count())
	}
}

func TestRoutingDeleteRemovesOnlyItsOwnBranch(t *testing.T) {
	newTestSession(t, []string{
		"set routing-options router-id 192.0.2.1",
		"set protocols bgp asn 64512",
		"set protocols bgp peer transit-a remote-as 65000",
		"set protocols bgp peer transit-a neighbor 192.0.2.1",
		"set protocols bgp peer transit-b remote-as 65001",
		"set protocols ospf area 0 interface ge-1-0",
	})

	captureOutput(func() { stageConfigStatement("delete protocols bgp peer transit-a") })
	candidate := strings.Join(configSession.Candidate(), "\n")
	if strings.Contains(candidate, "transit-a") || !strings.Contains(candidate, "transit-b") {
		t.Fatalf("delete of one peer removed the wrong statements:\n%s", candidate)
	}

	captureOutput(func() { stageConfigStatement("delete protocols bgp") })
	candidate = strings.Join(configSession.Candidate(), "\n")
	if strings.Contains(candidate, "protocols bgp") || !strings.Contains(candidate, "protocols ospf") ||
		!strings.Contains(candidate, "routing-options router-id") {
		t.Fatalf("delete protocols bgp removed the wrong statements:\n%s", candidate)
	}

	output := captureOutput(func() { stageConfigStatement("delete protocols bgp peer transit-z") })
	if !strings.Contains(output, "statement not found") {
		t.Fatalf("deleting a missing statement must say so, got %q", output)
	}
}

func TestShellAccessIsRestrictedToRoot(t *testing.T) {
	previous := loginUsername
	t.Cleanup(func() { loginUsername = previous })

	for _, user := range []string{"floofos", "operator", "admin", "irsyad", ""} {
		loginUsername = user
		if user == "" {
			t.Setenv("FLOOFCTL_REAL_USER", "floofos")
		}
		if shellAccessAllowed() {
			t.Errorf("user %q must not be allowed into the shell", user)
		}
	}

	loginUsername = "root"
	if !shellAccessAllowed() {
		t.Error("root must be allowed into the shell")
	}
}

func TestDeniedShellAccessPrintsRefusalAndStaysInCLI(t *testing.T) {
	previous := loginUsername
	t.Cleanup(func() { loginUsername = previous })
	loginUsername = "floofos"

	output := captureOutput(executeStartShell)

	if !strings.Contains(output, "restricted to the root user") {
		t.Fatalf("expected a refusal, got %q", output)
	}
	if strings.Contains(output, "Entering UNIX shell") {
		t.Fatalf("a non-root user reached the shell: %q", output)
	}
}
