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
		"set firewall control-plane default-action discard",
		"set firewall control-plane term 10 destination-port 8080",
		"set firewall interface ge-1-0.100 input EDGE-IN",
		"set system login protection max-retry 5",
		"set service ssh rate-limit 10",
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
		"set firewall control-plne default-action discard":  "control-plne",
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
		"set firewall",
		"set firewall control-plane",
		"set firewall filter EDGE-IN term 10",
		"set service ssh",
		"set protocols bgp peer",
		"set protocols bgp peer transit-a",
		"set protocols bgp peer transit-a session",
		"set system logging routing",
		"delete system login user",
		"set system login user bob",
		"set system login user bob class",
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
		"delete system login user bob",
		"delete system login user bob ssh-key",
		"set system login user bob class operator",
		"set system login user bob service telnet",
		`set system login user bob password "secret 123"`,
		"set system login protection max-retry 5",
		"set system login protection disable",
		"delete firewall filter EDGE-IN term 10",
		"delete firewall control-plane term 10 destination-port 22",
		"delete firewall",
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
		"set system login user bob class operator",
	})

	captureOutput(func() { stageConfigStatement("delete system login user") })
	if configSession.Count() != 0 {
		t.Fatalf("delete system login user wiped %d statements from the candidate", configSession.Count())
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

func TestShellAccessNeedsSuperUser(t *testing.T) {
	previous := currentUser
	t.Cleanup(func() { currentUser = previous })

	for _, privilege := range []UserPrivilege{PrivilegeViewer, PrivilegeOperator} {
		currentUser = &User{Username: "bob", Privilege: privilege}
		if shellAccessAllowed() {
			t.Errorf("class %s must not be allowed into the shell", className(privilege))
		}
	}

	currentUser = &User{Username: "alice", Privilege: PrivilegeAdmin}
	if !shellAccessAllowed() {
		t.Error("a super-user must be allowed into the shell")
	}
}

func TestDeniedShellAccessPrintsRefusalAndStaysInCLI(t *testing.T) {
	previous := currentUser
	t.Cleanup(func() { currentUser = previous })
	currentUser = &User{Username: "bob", Privilege: PrivilegeOperator}

	output := captureOutput(executeStartShell)

	if !strings.Contains(output, "permission denied for class operator") {
		t.Fatalf("expected a refusal, got %q", output)
	}
	if strings.Contains(output, "Entering UNIX shell") {
		t.Fatalf("an operator reached the shell: %q", output)
	}
}

func TestSystemValuesAreCheckedWhenTyped(t *testing.T) {
	newTestSession(t, nil)
	for _, statement := range []string{
		"set system name-server abc",
		"set system name-server fe80::1%ge-1-0",
		"set system ntp server bad_host!",
		"set system time-zone Mars/Olympus",
		"set system login protection max-retry 0",
		"set system login protection ban-time abc",
		"set system login protection find-time 99999999",
		"set system logging host 300.1.1.1",
		"set system logging host 192.0.2.50 port 70000",
		"set system logging host 192.0.2.50 transport sctp",
		"set system logging host 192.0.2.50 severity loud",
		"set system logging host 192.0.2.50 source-address nowhere",
		"set service ssh port 70000",
		"set service ssh rate-limit 0",
		"set service ssh listen-address fe80::1%ge-1-0",
		"set service telnet port 0",
		"set service telnet rate-limit 5000",
		"set service telnet listen-address nowhere",
	} {
		output := captureOutput(func() { stageConfigStatement(statement) })
		if configSession.Count() != 0 || !strings.Contains(output, "invalid") && !strings.Contains(output, "must be between") && !strings.Contains(output, "unknown timezone") {
			t.Errorf("%q must be refused when typed, not at commit:\n%s", statement, output)
		}
	}

	for _, statement := range []string{
		"set system name-server 2606:4700:4700::1111",
		"set system ntp server time.cloudflare.com",
		"set system login protection ban-time 3600",
		"set system logging host 192.0.2.50 severity warning",
		"set service ssh port 2298",
	} {
		if output := captureOutput(func() { stageConfigStatement(statement) }); output != "" {
			t.Errorf("%q is valid:\n%s", statement, output)
		}
	}
}

func TestStagedStatementsCanAlwaysBeDeletedAgain(t *testing.T) {
	newTestSession(t, nil)
	configSession.Replace([]string{
		"set system name-server abc",
		`set system login user ops1 ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC7qRmdw2oKhHLuCzCsse5Fedoks4KwNHa5sPYF+4lq3 ops1@uji"`,
	})

	for _, statement := range []string{
		"delete system name-server abc",
		`delete system login user ops1 ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC7qRmdw2oKhHLuCzCsse5Fedoks4KwNHa5sPYF+4lq3 ops1@uji"`,
	} {
		if output := captureOutput(func() { stageConfigStatement(statement) }); output != "" {
			t.Errorf("%q must remove the staged statement:\n%s", statement, output)
		}
	}
	if len(configSession.Candidate()) != 0 {
		t.Fatalf("candidate still holds %q", configSession.Candidate())
	}
}
