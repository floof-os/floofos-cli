/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package snmp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func useTestConfig(t *testing.T, content string) *[]string {
	t.Helper()
	previousFile, previousSystemctl, previousState := ConfigFile, systemctl, unitState
	t.Cleanup(func() { ConfigFile, systemctl, unitState = previousFile, previousSystemctl, previousState })

	ConfigFile = filepath.Join(t.TempDir(), "snmpd-dataplane.conf")
	if content != "" {
		os.WriteFile(ConfigFile, []byte(content), 0644)
	}
	var calls []string
	systemctl = func(args ...string) error { calls = append(calls, strings.Join(args, " ")); return nil }
	unitState = func(query, unit string) string { return "inactive" }
	return &calls
}

func TestCommunityReplacesEveryFamilyAndStartsTheAgent(t *testing.T) {
	calls := useTestConfig(t, "# Community strings (read-only)\nrocommunity public default\nrocommunity6 public default\nsysLocation    FloofOS Router\nmaster agentx\n")

	if err := SetCommunity("n0c-ro"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(ConfigFile)
	want := "# Community strings (read-only)\nrocommunity n0c-ro default\nrocommunity6 n0c-ro default\nsysLocation    FloofOS Router\nmaster agentx\n"
	if string(data) != want {
		t.Fatalf("config\n--- got\n%s--- want\n%s", data, want)
	}
	if got := strings.Join(*calls, "; "); !strings.Contains(got, "enable snmpd-dataplane.service; restart snmpd-dataplane.service") || !strings.Contains(got, "restart vpp-snmp-agent.service") {
		t.Fatalf("systemctl calls: %s", got)
	}

	if err := SetCommunity("bad community"); err == nil {
		t.Fatal("a community with a space was accepted")
	}
}

func TestLocationAndContactCanBeSetAndRemoved(t *testing.T) {
	useTestConfig(t, "")

	SetLocation("Jakarta DC1 rack 4")
	SetContact("noc@example.net")
	if settings := Load(); settings.Location != "Jakarta DC1 rack 4" || settings.Contact != "noc@example.net" || settings.Community != "" {
		t.Fatalf("settings = %+v", settings)
	}

	SetLocation("")
	data, _ := os.ReadFile(ConfigFile)
	if strings.Contains(strings.ToLower(string(data)), "syslocation") || !strings.Contains(string(data), "sysContact     noc@example.net\n") {
		t.Fatalf("config after removing the location:\n%s", data)
	}
}

func TestDeletingTheCommunityStopsTheAgent(t *testing.T) {
	calls := useTestConfig(t, "rocommunity n0c default\nrocommunity6 n0c default\n")

	if err := DeleteCommunity(); err != nil {
		t.Fatal(err)
	}
	if Load().Community != "" {
		t.Fatal("community still configured")
	}
	if got := strings.Join(*calls, "; "); got != "stop vpp-snmp-agent.service; disable vpp-snmp-agent.service; stop snmpd-dataplane.service; disable snmpd-dataplane.service" {
		t.Fatalf("systemctl calls: %s", got)
	}
}
