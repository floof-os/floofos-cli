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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/config"
)

func useTempConfirmFile(t *testing.T) {
	t.Helper()

	previous := commitConfirmFile
	t.Cleanup(func() { commitConfirmFile = previous })

	commitConfirmFile = filepath.Join(t.TempDir(), "commit-confirm.json")
}

func TestPendingCommitConfirmReadsBackWhatWasWritten(t *testing.T) {
	useTempConfirmFile(t)
	newTestSession(t, []string{"set bgp asn 64512", "set service ssh port 22"})

	if _, found := pendingCommitConfirm(); found {
		t.Fatal("no confirmation should be pending yet")
	}

	state := commitConfirmState{
		Statements: configSession.Active(),
		Deadline:   "2026-09-21T10:00:00+07:00",
		User:       "irsyad",
	}

	data, err := os.ReadFile(commitConfirmFile)
	if err == nil {
		t.Fatalf("unexpected pre-existing state: %s", data)
	}

	writeConfirmState(t, state)

	loaded, found := pendingCommitConfirm()
	if !found {
		t.Fatal("the pending confirmation was not read back")
	}
	if len(loaded.Statements) != 2 || loaded.User != "irsyad" {
		t.Fatalf("unexpected state: %+v", loaded)
	}
}

func writeConfirmState(t *testing.T, state commitConfirmState) {
	t.Helper()

	var builder strings.Builder
	builder.WriteString(`{"statements":[`)
	for index, statement := range state.Statements {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`"` + statement + `"`)
	}
	builder.WriteString(`],"deadline":"` + state.Deadline + `","user":"` + state.User + `"}`)

	if err := os.WriteFile(commitConfirmFile, []byte(builder.String()), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCancelCommitConfirmIsSilentWhenNothingIsPending(t *testing.T) {
	useTempConfirmFile(t)

	if cancelCommitConfirm() {
		t.Fatal("cancelling with no pending confirmation must report false")
	}
}

func TestRollbackTargetRestoresThePreCommitConfiguration(t *testing.T) {
	before := []string{
		"set bgp asn 64512",
		"set bgp peer transit-a remote-as 65000",
		"set service ssh port 22",
	}
	after := []string{
		"set bgp asn 64512",
		"set bgp peer transit-a remote-as 65999",
		"set service ssh port 2222",
		"set bgp router-id 10.0.0.1",
	}

	pending, _ := orderedStatements(config.Diff(after, before), before)

	joined := strings.Join(pending, "\n")
	for _, want := range []string{
		"delete bgp router-id",
		"set bgp peer transit-a remote-as 65000",
		"set service ssh port 22",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("rollback plan is missing %q:\n%s", want, joined)
		}
	}

	if !strings.HasPrefix(pending[0], "delete ") {
		t.Fatalf("removals must be applied first, got %q", pending[0])
	}
}

func TestOrderedStatementsPutsGlobalBeforePeer(t *testing.T) {
	target := []string{
		"set service ssh port 22",
		"set bgp peer transit-a remote-as 65000",
		"set bgp asn 64512",
	}
	pending, _ := orderedStatements(config.Diff(nil, target), target)

	if pending[0] != "set bgp asn 64512" {
		t.Fatalf("global BGP must be applied first, got %q", pending[0])
	}
	if pending[len(pending)-1] != "set service ssh port 22" {
		t.Fatalf("service statements must come last, got %q", pending[len(pending)-1])
	}
}

func TestOrderedStatementsCollapsesWholeObjectDeletions(t *testing.T) {
	before := []string{"set bgp asn 64512"}
	after := []string{
		"set bgp asn 64512",
		"set bgp peer transit-a remote-as 65000",
		"set bgp peer transit-a neighbor 192.0.2.1",
		"set bgp peer transit-a description \"upstream\"",
		`create user bob password "$6$abc"`,
	}

	pending, _ := orderedStatements(config.Diff(after, before), before)

	joined := strings.Join(pending, "\n")
	if strings.Count(joined, "delete bgp peer transit-a") != 1 {
		t.Fatalf("the peer must be removed once, as a whole:\n%s", joined)
	}
	if strings.Contains(joined, "delete bgp peer transit-a remote-as") {
		t.Fatalf("per-field deletions must be collapsed:\n%s", joined)
	}
	if !strings.Contains(joined, "delete user bob") {
		t.Fatalf("the user was not removed:\n%s", joined)
	}
}

func TestOrderedStatementsKeepsFieldDeletionWhenObjectSurvives(t *testing.T) {
	before := []string{
		"set bgp peer transit-a remote-as 65000",
	}
	after := []string{
		"set bgp peer transit-a remote-as 65000",
		"set bgp peer transit-a description \"upstream\"",
	}

	pending, _ := orderedStatements(config.Diff(after, before), before)

	joined := strings.Join(pending, "\n")
	if !strings.Contains(joined, "delete bgp peer transit-a description") {
		t.Fatalf("a single field must be removed on its own:\n%s", joined)
	}
	if strings.Contains(joined, "\ndelete bgp peer transit-a\n") || joined == "delete bgp peer transit-a" {
		t.Fatalf("a surviving peer must not be deleted wholesale:\n%s", joined)
	}
}
