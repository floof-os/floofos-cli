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
	"path/filepath"
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/config"
)

func newTestSession(t *testing.T, active []string) {
	t.Helper()

	previousSession := configSession
	previousMode := currentMode
	previousHostname := currentHostname
	previousUser := loginUsername

	t.Cleanup(func() {
		configSession = previousSession
		currentMode = previousMode
		currentHostname = previousHostname
		loginUsername = previousUser
	})

	configSession = config.NewSession(filepath.Join(t.TempDir(), "candidate.json"))
	configSession.Begin(active)
	currentMode = ConfigurationMode
	currentHostname = "CORE-ROUTER-JKT"
	loginUsername = "irsyad"
}

func TestPromptMarkerTracksPendingChanges(t *testing.T) {
	newTestSession(t, []string{"set bgp asn 64512", "set service ssh port 22"})

	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[.]# " {
		t.Fatalf("clean prompt = %q", got)
	}

	if !stageConfigStatement("set bgp router-id 10.0.0.1") {
		t.Fatal("statement was not staged")
	}
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[1]# " {
		t.Fatalf("prompt after one addition = %q", got)
	}

	stageConfigStatement("set service ssh port 2222")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[2]# " {
		t.Fatalf("a value change must add exactly one, got %q", got)
	}

	stageConfigStatement("delete bgp router-id")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[1]# " {
		t.Fatalf("undoing an addition must drop the count, got %q", got)
	}

	stageConfigStatement("set service ssh port 22")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[.]# " {
		t.Fatalf("returning to the running value must clear the marker, got %q", got)
	}
}

func TestDeletingRunningStatementCountsAsChange(t *testing.T) {
	newTestSession(t, []string{"set bgp asn 64512", "set bgp router-id 10.0.0.1"})

	stageConfigStatement("delete bgp router-id")
	if configSession.Count() != 1 {
		t.Fatalf("expected 1 change, got %d", configSession.Count())
	}

	compare := configSession.Compare()
	if compare != "-  set bgp router-id 10.0.0.1\n" {
		t.Fatalf("unexpected compare output: %q", compare)
	}
}

func TestOperationalModeNeverStages(t *testing.T) {
	newTestSession(t, []string{"set bgp asn 64512"})
	currentMode = OperationalMode

	if stageConfigStatement("set bgp router-id 10.0.0.1") {
		t.Fatal("operational mode must not stage configuration")
	}
	if configSession.Count() != 0 {
		t.Fatalf("candidate was modified in operational mode: %d", configSession.Count())
	}
}

func TestCommitReplayIsNotRestaged(t *testing.T) {
	newTestSession(t, []string{"set bgp asn 64512"})

	applyingCommit = true
	defer func() { applyingCommit = false }()

	if stageConfigStatement("set bgp router-id 10.0.0.1") {
		t.Fatal("statements replayed by commit must not be staged again")
	}
}

func TestDiscardClearsCandidate(t *testing.T) {
	newTestSession(t, []string{"set bgp asn 64512"})

	stageConfigStatement("set bgp router-id 10.0.0.1")
	stageConfigStatement("set hostname edge-1")
	if configSession.Count() != 2 {
		t.Fatalf("expected 2 changes, got %d", configSession.Count())
	}

	configSession.Discard()
	if configSession.Count() != 0 {
		t.Fatalf("discard must clear the candidate, got %d", configSession.Count())
	}
	if configMarker() != "[.]" {
		t.Fatalf("marker after discard = %q", configMarker())
	}
}

func TestStatementRankOrdersPeerAfterGlobal(t *testing.T) {
	ordered := []string{
		"set bgp asn 64512",
		"set bgp policy upstream remote-as 65000",
		"set bgp peer transit-a remote-as 65000",
		"set bgp system kernel table 100",
		"set hostname edge-1",
		`create user bob password "$6$abc"`,
		`set service ssh key bob "ssh-ed25519 AAAA"`,
		"set service ssh port 22",
		"set security firewall enable",
		"set acl-plugin interface xe0 input acl 1",
	}

	for index := 1; index < len(ordered); index++ {
		if statementRank(ordered[index-1]) > statementRank(ordered[index]) {
			t.Fatalf("%q must not outrank %q", ordered[index-1], ordered[index])
		}
	}
}

func TestOperationalPromptShowsUserAndHost(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode

	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT> " {
		t.Fatalf("operational prompt = %q", got)
	}
}

func TestCompareRendersModificationAsTwoLines(t *testing.T) {
	newTestSession(t, []string{"set bgp peer transit-a remote-as 65000"})

	stageConfigStatement("set bgp peer transit-a remote-as 65001")

	compare := configSession.Compare()
	lines := strings.Split(strings.TrimRight(compare, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 rendered lines, got %q", compare)
	}
	if !strings.HasPrefix(lines[0], "-  ") || !strings.HasPrefix(lines[1], "+  ") {
		t.Fatalf("unexpected compare layout: %q", compare)
	}
	if configSession.Count() != 1 {
		t.Fatalf("a modification must count as one change, got %d", configSession.Count())
	}
}
