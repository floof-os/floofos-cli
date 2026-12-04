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

func TestOnlyCommitCheckShowsBIRDWarningsInFloofOSTerms(t *testing.T) {
	newTestSession(t, nil)
	stageAll(t, testRouting)

	pathvector := "#!/bin/sh\necho \"$@\" >> \"" + filepath.Join(filepath.Dir(pathvectorBinary), "pathvector.log") + "\"\n" +
		"cp \"$(dirname \"$4\")\"/bird/*.conf \"$(dirname \"$4\")\"/cache/ 2>/dev/null\nexit 0\n"
	bird := "#!/bin/sh\n" +
		"echo 'bird: ./AS174_UP1.conf:3:1: Extended messages required but not enabled' >&2\n" +
		"echo 'bird: ./AS174_UP1.conf:9:1: Extended messages required but not enabled' >&2\n" +
		"echo 'bird: ./AS174_UP1.conf:5:1: Something BIRD does not like' >&2\n" +
		"echo 'bird: ./manual-floofos-ospf.conf:9:5: Authentication and password options should be used together' >&2\n" +
		"echo 'bird: bird.conf:221:33: Inferring function reject_out_of_bounds_routes return type from its return value: int' >&2\n" +
		"exit 0\n"
	for path, script := range map[string]string{pathvectorBinary: pathvector, birdBinary: bird} {
		if err := os.WriteFile(path, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}

	output := captureOutput(commitCheck)

	for _, want := range []string{
		"warning: protocols bgp peer UP1: capability require-extended-messages needs capability extended-messages enable\n",
		"warning: protocols bgp peer UP1: Something BIRD does not like\n",
		"warning: protocols ospf area 0 interface ge-1-0: authentication and key only work together, set both or neither\n",
		"configuration check succeeds",
	} {
		if strings.Count(output, want) != 1 {
			t.Errorf("commit check output must contain %q once:\n%s", want, output)
		}
	}
	if strings.Contains(output, "bird:") || strings.Contains(output, "Inferring function") {
		t.Fatalf("raw BIRD text leaked into the output:\n%s", output)
	}

	if committed := captureOutput(func() { applyCandidate() }); strings.Contains(committed, "warning:") {
		t.Fatalf("commit must not repeat the BIRD warnings:\n%s", committed)
	}
}

func TestCommitKeepsNoBackupFiles(t *testing.T) {
	newTestSession(t, nil)
	stageAll(t, testRouting)
	captureOutput(func() { applyCandidate() })
	stageAll(t, "set protocols ospf area 0 interface ge-1-0 cost 20")
	captureOutput(func() { applyCandidate() })

	for _, path := range []string{pathvectorFile + ".bak", ospfConfigFile + ".bak"} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s was left behind", path)
		}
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

func TestReadOnlyUsersNeverSeeRoutingSecrets(t *testing.T) {
	newTestSession(t, nil)
	statements := strings.Join([]string{
		"set routing-options router-id 192.0.2.1",
		"set protocols bgp asn 205018",
		"set protocols bgp peer UPSTREAM1 remote-as 142264",
		"set protocols bgp peer UPSTREAM1 neighbor 198.15.25.48",
		`set protocols bgp peer UPSTREAM1 session password "bgpmd5test"`,
	}, "\n") + "\n"
	if err := os.WriteFile(routingStatementsFile, []byte(statements), 0644); err != nil {
		t.Fatal(err)
	}
	configSession.Close()

	currentUser = &User{Username: "view1", Privilege: PrivilegeViewer}
	for name, show := range map[string]func(){
		"show running-config protocols bgp": func() { showRoutingConfiguration([]string{"protocols", "bgp"}) },
		"show bgp peer UPSTREAM1 effective": func() { showBGPPeerEffective("UPSTREAM1") },
	} {
		output := captureOutput(show)
		if strings.Contains(output, "bgpmd5test") || !strings.Contains(output, `"****"`) {
			t.Errorf("%s shows the BGP password to a read-only user:\n%s", name, output)
		}
	}

	currentUser = &User{Username: "irsyad", Privilege: PrivilegeAdmin}
	if output := captureOutput(func() { showBGPPeerEffective("UPSTREAM1") }); !strings.Contains(output, "bgpmd5test") {
		t.Fatalf("a super-user still sees the password:\n%s", output)
	}
}
