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
		"set bgp asn 64512",
		"set bgp router-id 10.0.0.1",
		"set bgp peer transit-a remote-as 65000",
		"set bgp peer transit-a neighbor 192.0.2.1",
		"set bgp prefixes 192.0.2.0/24",
		"set security firewall enable",
		"set security fail2ban maxretry 5",
		"set security rate-limit ssh 10",
		"set service ssh port 2222",
		"set system time-zone Asia/Jakarta",
		"set hostname CORE-ROUTER-JKT",
		"delete bgp peer transit-a",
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
		"set bgp peer transit-a remote-ass 65000": "remote-ass",
		"set security firewal enable":             "firewal",
		"set service ssh prt 2222":                "prt",
		"set bgp rooter-id 10.0.0.1":              "rooter-id",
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
	newTestSession(t, []string{"set bgp asn 64512"})

	output := captureOutput(func() {
		stageConfigStatement("set bgp peer transit-a remote-ass 65000")
	})

	if !strings.Contains(output, "remote-ass") {
		t.Fatalf("expected an unknown-input message, got %q", output)
	}
	if configSession.Count() != 0 {
		t.Fatalf("an invalid statement must not reach the candidate, count = %d", configSession.Count())
	}
}

func TestStagingAcceptsValidStatements(t *testing.T) {
	newTestSession(t, []string{"set bgp asn 64512"})

	output := captureOutput(func() {
		stageConfigStatement("set bgp peer transit-a remote-as 65000")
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
		"set bgp",
		"delete bgp",
		"set security",
		"set security firewall",
		"set service ssh",
		"set bgp peer",
		"set bgp peer transit-a",
		"set bgp peer transit-a session",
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
		"set bgp merge-paths",
		"set bgp merge-paths disable",
		"set bgp system kernel table 100",
		"set bgp peer transit-a shutdown",
		"delete bgp peer transit-a",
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
		"set bgp asn 64512",
		"set bgp peer transit-a remote-as 65000",
		`create user bob password "$6$abc"`,
	})

	for _, statement := range []string{"delete bgp", "delete user"} {
		captureOutput(func() { stageConfigStatement(statement) })
		if configSession.Count() != 0 {
			t.Fatalf("%q wiped %d statements from the candidate", statement, configSession.Count())
		}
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
