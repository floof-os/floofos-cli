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

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/security"
)

func TestTelnetStatements(t *testing.T) {
	newTestSession(t, nil)
	resetHelpCache()

	for _, statement := range []string{
		"set service telnet",
		"set service telnet port 2323",
		"set service telnet listen-address 192.0.2.1",
		"set service telnet rate-limit 10",
		"set service ssh rate-limit 20",
		"delete service telnet",
		"delete service telnet port",
		"delete service telnet listen-address",
		"delete service telnet listen-address 192.0.2.1",
		"delete service telnet rate-limit",
		"delete service ssh rate-limit",
	} {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("%s rejected: %s", statement, message)
		}
	}

	for statement, want := range map[string]string{
		"set service telnet prot 23": "prot",
		"set service telnet port":    "incomplete",
	} {
		if message, ok := validateStatement(statement); ok || !strings.Contains(message, want) {
			t.Errorf("%s: ok=%v message %q, want %q", statement, ok, message, want)
		}
	}

	if got := config.DeleteForm("set service telnet"); got != "delete service telnet" {
		t.Fatalf("delete form of the telnet switch: %q", got)
	}
	if got := config.DeleteForm("set service telnet listen-address 192.0.2.1"); got != "delete service telnet listen-address 192.0.2.1" {
		t.Fatalf("delete form of a listen address: %q", got)
	}
}

func TestTelnetOptionsNeedTheServer(t *testing.T) {
	newTestSession(t, nil)

	problems := strings.Join(candidateProblems([]string{"set service telnet port 2323"}), "\n")
	if !strings.Contains(problems, "service telnet port has no effect while telnet is disabled") {
		t.Fatalf("problems: %q", problems)
	}
	if problems := candidateProblems([]string{"set service telnet", "set service telnet port 2323"}); len(problems) > 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
}

func TestRunningConfigShowsTelnetWhenEnabled(t *testing.T) {
	newTestSession(t, nil)
	previous := readTelnet
	t.Cleanup(func() { readTelnet = previous })

	readTelnet = func() security.TelnetSettings { return security.TelnetSettings{Port: 23} }
	if lines := telnetConfigLines(true); len(lines) != 0 {
		t.Fatalf("a disabled telnet server is rendered: %v", lines)
	}

	readTelnet = func() security.TelnetSettings {
		return security.TelnetSettings{Enabled: true, Port: 2323, Addresses: []string{"192.0.2.1"}}
	}
	want := "set service telnet\nset service telnet port 2323\nset service telnet listen-address 192.0.2.1"
	if got := strings.Join(telnetConfigLines(false), "\n"); got != want {
		t.Fatalf("telnet lines\n--- got\n%s\n--- want\n%s", got, want)
	}
}
