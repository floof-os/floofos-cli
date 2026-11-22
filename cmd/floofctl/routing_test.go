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
)

const testRouting = `set routing-options router-id 192.0.2.1
set protocols bgp asn 65000
set protocols bgp peer UP1 remote-as 174
set protocols bgp peer UP1 neighbor 203.0.113.1
set protocols ospf area 0 interface ge-1-0 cost 10`

func stageAll(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if output := captureOutput(func() { stageConfigStatement(line) }); strings.TrimSpace(output) != "" {
			t.Fatalf("staging %q printed %q", line, output)
		}
	}
}

func failingPathvector(t *testing.T, dryRun bool) {
	t.Helper()
	log := filepath.Join(filepath.Dir(pathvectorBinary), "pathvector.log")
	condition := `[ "$2" = "--dry-run" ]`
	if !dryRun {
		condition = `[ "$2" != "--dry-run" ]`
	}
	script := "#!/bin/sh\necho \"$@\" >> \"" + log + "\"\n" +
		"if " + condition + "; then echo 'level=fatal msg=\"bird: ./AS174_UP1.conf:2:5 syntax error\"'; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(pathvectorBinary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
}

func TestCommitWritesTheRoutingFilesAndRunsPathvector(t *testing.T) {
	newTestSession(t, []string{"set hostname EDGE-1"})
	stageAll(t, testRouting)

	if !routingPending(configSession.Candidate()) {
		t.Fatal("staged routing statements must be pending")
	}

	output := captureOutput(func() {
		if !applyCandidate() {
			t.Error("applyCandidate failed")
		}
	})
	if strings.Contains(output, "error") {
		t.Fatalf("unexpected output:\n%s", output)
	}

	stored := strings.Join(readRoutingStatements(), "\n")
	for _, want := range strings.Split(testRouting, "\n") {
		if !strings.Contains(stored, want) {
			t.Errorf("routing.conf is missing %q:\n%s", want, stored)
		}
	}

	rendered, err := os.ReadFile(pathvectorFile)
	if err != nil || !strings.Contains(string(rendered), "asn: 65000") || !strings.Contains(string(rendered), `hostname "EDGE-1";`) {
		t.Fatalf("pathvector.yml was not rendered: %v\n%s", err, rendered)
	}
	if ospf, err := os.ReadFile(ospfConfigFile); err != nil || !strings.Contains(string(ospf), `interface "ge-1-0"`) {
		t.Fatalf("the OSPF file was not rendered: %v\n%s", err, ospf)
	}

	calls := pathvectorCalls(t)
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "generate --dry-run -c ") || calls[1] != "generate" {
		t.Fatalf("pathvector calls = %q, want a dry-run then generate", calls)
	}

	if routingPending(configSession.Candidate()) {
		t.Fatal("nothing must be pending right after the commit")
	}
}

func TestCommitStopsWhenTheDryRunFails(t *testing.T) {
	newTestSession(t, nil)
	stageAll(t, testRouting)
	failingPathvector(t, true)

	output := captureOutput(func() {
		if applyCandidate() {
			t.Error("applyCandidate must fail when the dry-run fails")
		}
	})

	if !strings.Contains(output, "rejected by Pathvector/BIRD") || !strings.Contains(output, "syntax error") {
		t.Fatalf("the dry-run error was not reported:\n%s", output)
	}
	if len(readRoutingStatements()) != 0 {
		t.Fatal("routing.conf was written although the dry-run failed")
	}
	if _, err := os.Stat(pathvectorFile); err == nil {
		t.Fatal("pathvector.yml was written although the dry-run failed")
	}
}

func TestFailedGenerateRestoresThePreviousFiles(t *testing.T) {
	newTestSession(t, nil)
	if err := os.WriteFile(pathvectorFile, []byte("previous: true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	stageAll(t, testRouting)
	failingPathvector(t, false)

	output := captureOutput(func() {
		if applyCandidate() {
			t.Error("applyCandidate must fail when pathvector generate fails")
		}
	})

	if !strings.Contains(output, "previous routing configuration was restored") {
		t.Fatalf("the failure was not reported:\n%s", output)
	}
	if data, _ := os.ReadFile(pathvectorFile); string(data) != "previous: true\n" {
		t.Fatalf("pathvector.yml was not restored: %q", data)
	}
	if _, err := os.Stat(ospfConfigFile); err == nil {
		t.Fatal("the new OSPF file was left behind")
	}
	if len(readRoutingStatements()) != 0 {
		t.Fatal("routing.conf must keep the old statements")
	}
	if configSession.Count() == 0 {
		t.Fatal("the candidate must keep the uncommitted changes")
	}
}

func TestCommitCheckReportsRoutingErrors(t *testing.T) {
	newTestSession(t, nil)
	stageAll(t, "set protocols bgp peer UP1 remote-as 174")

	output := captureOutput(commitCheck)

	for _, want := range []string{"routing-options router-id is required", "protocols bgp asn is required", "at least one neighbor", "configuration check-out failed"} {
		if !strings.Contains(output, want) {
			t.Errorf("commit check output is missing %q:\n%s", want, output)
		}
	}
	if len(pathvectorCalls(t)) != 0 {
		t.Fatal("pathvector must not run when the configuration has errors")
	}
}

func TestRunningConfigShowsRoutingStatements(t *testing.T) {
	newTestSession(t, nil)
	if err := writeRoutingStatements(strings.Split(testRouting, "\n")); err != nil {
		t.Fatal(err)
	}

	running := strings.Join(renderRunningConfig(), "\n")
	for _, want := range strings.Split(testRouting, "\n") {
		if !strings.Contains(running, want) {
			t.Errorf("running config is missing %q", want)
		}
	}

	suppressPager = true
	defer func() { suppressPager = false }()
	output := captureOutput(func() { showRoutingConfiguration([]string{"protocols", "bgp"}) })
	if strings.Contains(output, "routing-options") || strings.Contains(output, "ospf") || !strings.Contains(output, "peer UP1 remote-as 174") {
		t.Fatalf("show running-config protocols bgp printed:\n%s", output)
	}
}

func TestRollbackRegeneratesRoutingOnTheNextCommit(t *testing.T) {
	newTestSession(t, nil)
	if err := writeRoutingStatements(strings.Split(testRouting, "\n")); err != nil {
		t.Fatal(err)
	}
	configSession.Committed(renderRunningConfig())

	if routingPending(configSession.Candidate()) && fileContent(pathvectorFile) != "" {
		t.Fatal("unexpected pending routing change")
	}

	routingRegenerate = true
	captureOutput(func() {
		if !applyCandidate() {
			t.Error("applyCandidate failed")
		}
	})

	if calls := pathvectorCalls(t); len(calls) == 0 || calls[len(calls)-1] != "generate" {
		t.Fatalf("pathvector generate did not run after a rollback: %q", calls)
	}
	if routingRegenerate {
		t.Fatal("the regenerate flag must be cleared after a successful commit")
	}
}

func TestRoutingStatementsAreNeverReplayedThroughVPP(t *testing.T) {
	newTestSession(t, nil)
	stageAll(t, testRouting)

	pending, _ := pendingStatements()
	for _, statement := range pending {
		if !strings.HasPrefix(statement, "set routing-options") && !strings.HasPrefix(statement, "set protocols") {
			t.Fatalf("unexpected pending statement %q", statement)
		}
	}

	output := captureOutput(func() {
		if !applyCandidate() {
			t.Error("applyCandidate failed")
		}
	})

	if strings.Contains(output, "error") || strings.Contains(output, "vppctl") {
		t.Fatalf("a routing statement was replayed outside the routing pipeline:\n%s", output)
	}
}

func TestEffectiveShowsPeerGroupInheritance(t *testing.T) {
	newTestSession(t, []string{
		"set routing-options router-id 192.0.2.1",
		"set protocols bgp asn 65000",
		"set protocols bgp peer-group TRANSIT import local-pref 90",
		"set protocols bgp peer UP1 peer-group TRANSIT",
		"set protocols bgp peer UP1 remote-as 174",
		"set protocols bgp peer UP1 neighbor 203.0.113.1",
	})

	suppressPager = true
	defer func() { suppressPager = false }()
	output := captureOutput(func() { showBGPPeerEffective("UP1") })

	if !strings.Contains(output, "peer-group TRANSIT") || !strings.Contains(output, "import local-pref") {
		t.Fatalf("effective output:\n%s", output)
	}
	if missing := captureOutput(func() { showBGPPeerEffective("NOPE") }); !strings.Contains(missing, "not configured") {
		t.Fatalf("an unknown peer must be reported, got %q", missing)
	}
}
