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
	newTestSession(t, []string{"set protocols bgp asn 64512", "set service ssh port 22"})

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
		"set protocols bgp asn 64512",
		"set protocols bgp peer transit-a remote-as 65000",
		"set service ssh port 22",
	}
	after := []string{
		"set protocols bgp asn 64512",
		"set protocols bgp peer transit-a remote-as 65999",
		"set service ssh port 2222",
		"set routing-options router-id 10.0.0.1",
	}

	pending, _ := orderedStatements(config.Diff(after, before), before)

	joined := strings.Join(pending, "\n")
	for _, want := range []string{
		"delete routing-options router-id",
		"set protocols bgp peer transit-a remote-as 65000",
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

func TestOrderedStatementsPutsSystemBeforeServices(t *testing.T) {
	target := []string{
		"set service ssh port 22",
		"set system time-zone Asia/Jakarta",
		"set hostname edge-1",
	}
	pending, _ := orderedStatements(config.Diff(nil, target), target)

	if pending[0] != "set hostname edge-1" {
		t.Fatalf("the hostname must be applied first, got %q", pending[0])
	}
	if pending[len(pending)-1] != "set service ssh port 22" {
		t.Fatalf("service statements must come last, got %q", pending[len(pending)-1])
	}
}

func TestOrderedStatementsCollapsesWholeUserDeletions(t *testing.T) {
	before := []string{"set hostname edge-1"}
	after := []string{
		"set hostname edge-1",
		"set system login user bob class operator",
		`set system login user bob password "$6$abc"`,
		"set system login user bob service ssh",
	}

	pending, _ := orderedStatements(config.Diff(after, before), before)

	joined := strings.Join(pending, "\n")
	if len(pending) != 1 || strings.Count(joined, "delete system login user bob") != 1 {
		t.Fatalf("the user must be removed once:\n%s", joined)
	}
}

func TestRoutingRemovalsUseTheirOwnKey(t *testing.T) {
	before := []string{"set protocols bgp peer transit-a remote-as 65000"}
	after := []string{
		"set protocols bgp peer transit-a remote-as 65000",
		"set protocols bgp peer transit-a description \"upstream\"",
	}

	pending, _ := orderedStatements(config.Diff(after, before), before)

	if len(pending) != 1 || pending[0] != "delete protocols bgp peer transit-a description" {
		t.Fatalf("unexpected removal plan: %q", pending)
	}
}
