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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/security"
)

func newTestSession(t *testing.T, active []string) {
	t.Helper()

	previousSession := configSession
	previousMode := currentMode
	previousHostname := currentHostname
	previousUser := currentUser
	previousProtection := readLoginProtection
	previousPasswd := passwdFile

	t.Cleanup(func() {
		configSession = previousSession
		currentMode = previousMode
		currentHostname = previousHostname
		currentUser = previousUser
		readLoginProtection = previousProtection
		passwdFile = previousPasswd
	})

	previousHostnameFile := hostnameFile
	t.Cleanup(func() { hostnameFile = previousHostnameFile })

	scratch := t.TempDir()
	useTestRoutingFiles(t, scratch)
	useTestFirewallFiles(t, scratch)
	hostnameFile = filepath.Join(scratch, "hostname")
	if err := os.WriteFile(hostnameFile, []byte("CORE-ROUTER-JKT\n"), 0644); err != nil {
		t.Fatal(err)
	}

	configSession = config.NewSession(filepath.Join(scratch, "candidate.json"))
	configSession.Begin(active)
	currentMode = ConfigurationMode
	currentHostname = "CORE-ROUTER-JKT"
	currentUser = &User{Username: "irsyad", Privilege: PrivilegeAdmin}
	passwdFile = filepath.Join(scratch, "passwd")
	readLoginProtection = func() security.LoginProtection {
		return security.LoginProtection{Enabled: true, MaxRetry: security.DefaultMaxRetry, BanTime: security.DefaultBanTime, FindTime: security.DefaultFindTime}
	}
}

func useTestFirewallFiles(t *testing.T, scratch string) {
	t.Helper()

	previous := []string{firewallStatementsFile, nftRulesFile, firewallBootFile, vppcfgDumpFile}
	previousNFT, previousRegenerate := nft, firewallRegenerate
	t.Cleanup(func() {
		firewallStatementsFile, nftRulesFile, firewallBootFile, vppcfgDumpFile = previous[0], previous[1], previous[2], previous[3]
		nft, firewallRegenerate = previousNFT, previousRegenerate
	})

	firewallStatementsFile = filepath.Join(scratch, "firewall.conf")
	nftRulesFile = filepath.Join(scratch, "nftables.d", "floofos.nft")
	firewallBootFile = filepath.Join(scratch, "firewall.vpp")
	vppcfgDumpFile = filepath.Join(scratch, "dataplane.yaml")
	nft = func(args ...string) ([]byte, error) { return nil, nil }
}

func useTestRoutingFiles(t *testing.T, scratch string) {
	t.Helper()

	previous := []string{routingStatementsFile, pathvectorFile, ospfConfigFile, routingScratchDir, linuxInterfaceDir, pathvectorBinary, birdBinary}
	previousRegenerate := routingRegenerate
	t.Cleanup(func() {
		routingStatementsFile, pathvectorFile, ospfConfigFile = previous[0], previous[1], previous[2]
		routingScratchDir, linuxInterfaceDir, pathvectorBinary = previous[3], previous[4], previous[5]
		birdBinary = previous[6]
		routingRegenerate = previousRegenerate
	})

	routingStatementsFile = filepath.Join(scratch, "routing.conf")
	pathvectorFile = filepath.Join(scratch, "pathvector.yml")
	ospfConfigFile = filepath.Join(scratch, "bird", "manual-floofos-ospf.conf")
	routingScratchDir = filepath.Join(scratch, "routing-scratch")
	linuxInterfaceDir = filepath.Join(scratch, "net")
	pathvectorBinary = filepath.Join(scratch, "pathvector")
	birdBinary = filepath.Join(scratch, "bird")
	routingRegenerate = false

	for _, name := range []string{"lo", "ge-1-0", "ge-1-1"} {
		if err := os.MkdirAll(filepath.Join(linuxInterfaceDir, name), 0755); err != nil {
			t.Fatal(err)
		}
	}

	script := "#!/bin/sh\necho \"$@\" >> \"" + filepath.Join(scratch, "pathvector.log") + "\"\nexit 0\n"
	if err := os.WriteFile(pathvectorBinary, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
}

func pathvectorCalls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(filepath.Dir(pathvectorBinary), "pathvector.log"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestPromptMarkerTracksPendingChanges(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512", "set service ssh port 22"})

	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[.]# " {
		t.Fatalf("clean prompt = %q", got)
	}

	if !stageConfigStatement("set routing-options router-id 10.0.0.1") {
		t.Fatal("statement was not staged")
	}
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[1]# " {
		t.Fatalf("prompt after one addition = %q", got)
	}

	stageConfigStatement("set service ssh port 2222")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[2]# " {
		t.Fatalf("a value change must add exactly one, got %q", got)
	}

	stageConfigStatement("delete routing-options router-id")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[1]# " {
		t.Fatalf("undoing an addition must drop the count, got %q", got)
	}

	stageConfigStatement("set service ssh port 22")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[.]# " {
		t.Fatalf("returning to the running value must clear the marker, got %q", got)
	}
}

func TestDeletingRunningStatementCountsAsChange(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512", "set routing-options router-id 10.0.0.1"})

	stageConfigStatement("delete routing-options router-id")
	if configSession.Count() != 1 {
		t.Fatalf("expected 1 change, got %d", configSession.Count())
	}

	compare := configSession.Compare()
	if compare != "-  set routing-options router-id 10.0.0.1\n" {
		t.Fatalf("unexpected compare output: %q", compare)
	}
}

func TestOperationalModeNeverStages(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512"})
	currentMode = OperationalMode

	if stageConfigStatement("set routing-options router-id 10.0.0.1") {
		t.Fatal("operational mode must not stage configuration")
	}
	if configSession.Count() != 0 {
		t.Fatalf("candidate was modified in operational mode: %d", configSession.Count())
	}
}

func TestCommitReplayIsNotRestaged(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512"})

	applyingCommit = true
	defer func() { applyingCommit = false }()

	if stageConfigStatement("set routing-options router-id 10.0.0.1") {
		t.Fatal("statements replayed by commit must not be staged again")
	}
}

func TestDiscardClearsCandidate(t *testing.T) {
	newTestSession(t, []string{"set protocols bgp asn 64512"})

	stageConfigStatement("set routing-options router-id 10.0.0.1")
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
		"set hostname edge-1",
		"set system time-zone Asia/Jakarta",
		`set system login user bob password "$6$abc"`,
		"set service ssh port 22",
		"set firewall control-plane default-action accept",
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
	newTestSession(t, []string{"set protocols bgp peer transit-a remote-as 65000"})

	stageConfigStatement("set protocols bgp peer transit-a remote-as 65001")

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

func TestPromptFollowsTheRunningHostname(t *testing.T) {
	newTestSession(t, nil)

	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[.]# " {
		t.Fatalf("initial prompt = %q", got)
	}

	if err := os.WriteFile(hostnameFile, []byte("ROLLED-BACK\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if got := getPrompt(); got != "irsyad@ROLLED-BACK[.]# " {
		t.Fatalf("the prompt did not follow the running hostname: %q", got)
	}
}

func TestDefaultResetHelpIsReachable(t *testing.T) {
	previousMode := currentMode
	t.Cleanup(func() { currentMode = previousMode })
	currentMode = ConfigurationMode

	cases := map[string][]string{
		"delete hostname":         {"<cr>", defaultHostname},
		"delete system":           {"time-zone", "logging"},
		"delete system time-zone": {"<cr>", defaultTimezone},
		"delete system logging":   {"<cr>", "enabled"},
		"show running-config":     {"<cr>", "all"},
		"show running-config all": {"<cr>"},
	}

	for prefix, wants := range cases {
		suppressPager = true
		output := captureOutput(func() { showHelp(prefix + " ?") })
		suppressPager = false

		for _, want := range wants {
			if !strings.Contains(output, want) {
				t.Errorf("%q ? does not mention %q:\n%s", prefix, want, output)
			}
		}
	}
}

func TestDefaultResetStatementsValidate(t *testing.T) {
	resetHelpCache()

	for _, statement := range []string{"delete hostname", "delete system time-zone", "delete system logging"} {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("validateStatement(%q) rejected it: %s", statement, message)
		}
	}

	if _, ok := validateStatement("delete system"); ok {
		t.Error("'delete system' must be rejected as incomplete")
	}
}

func TestTimestampsFollowTheRunningTimezone(t *testing.T) {
	previousFile := timezoneFile
	previousName := cachedZoneName
	previousZone := cachedZone
	t.Cleanup(func() {
		timezoneFile = previousFile
		cachedZoneName = previousName
		cachedZone = previousZone
	})

	scratch := t.TempDir()
	timezoneFile = filepath.Join(scratch, "timezone")

	if err := os.WriteFile(timezoneFile, []byte("Asia/Jakarta\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if name := systemZone().String(); name != "Asia/Jakarta" {
		t.Fatalf("systemZone() = %q, want Asia/Jakarta", name)
	}

	jakarta := systemNow()

	if err := os.WriteFile(timezoneFile, []byte("Etc/UTC\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if name := systemZone().String(); name != "Etc/UTC" {
		t.Fatalf("systemZone() = %q after the zone changed, want Etc/UTC", name)
	}

	utc := systemNow()

	if jakarta.Format("-0700") == utc.Format("-0700") {
		t.Fatal("the timestamp offset did not follow the timezone change")
	}
}

func TestSystemZoneFallsBackWhenTheFileIsMissing(t *testing.T) {
	previousFile := timezoneFile
	t.Cleanup(func() { timezoneFile = previousFile })

	timezoneFile = filepath.Join(t.TempDir(), "absent")

	if systemZone() == nil {
		t.Fatal("systemZone() must never return nil")
	}
}

func useTestCommitGeneration(t *testing.T) func() {
	t.Helper()
	previousPath, previousGeneration := commitGenerationPath, sessionGeneration
	previousChrony := chronyConfigFiles
	t.Cleanup(func() {
		commitGenerationPath, sessionGeneration = previousPath, previousGeneration
		chronyConfigFiles = previousChrony
	})

	scratch := t.TempDir()
	commitGenerationPath = filepath.Join(scratch, "0")
	chronyConfigFiles = []string{filepath.Join(scratch, "chrony.conf")}
	if err := os.Mkdir(commitGenerationPath, 0755); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-time.Hour)
	return func() {
		stamp = stamp.Add(time.Minute)
		os.Chtimes(commitGenerationPath, stamp, stamp)
	}
}

func TestCommitsFromOtherSessionsAreFollowed(t *testing.T) {
	newTestSession(t, nil)
	commitElsewhere := useTestCommitGeneration(t)
	os.WriteFile(chronyConfigFiles[0], []byte("server 192.0.2.10 iburst\n"), 0644)
	configSession.Begin(renderRunningConfig())
	sessionGeneration = commitGeneration()

	os.WriteFile(chronyConfigFiles[0], []byte("server 192.0.2.10 iburst\nserver 192.0.2.11 iburst\n"), 0644)
	commitElsewhere()
	output := captureOutput(func() { stageConfigStatement("set system ntp server 192.0.2.12") })
	if strings.Contains(output, "warning") || configSession.Compare() != "+  set system ntp server 192.0.2.12\n" {
		t.Fatalf("a session without own changes must silently follow the new commit:\n%s%s", output, configSession.Compare())
	}

	os.WriteFile(chronyConfigFiles[0], []byte("server 192.0.2.11 iburst\n"), 0644)
	commitElsewhere()
	output = captureOutput(func() { executeFloofOS("commit") })
	if !strings.Contains(output, "another commit changed the configuration") || !strings.Contains(output, "commit stopped") {
		t.Fatalf("a commit on top of another commit must stop for a review:\n%s", output)
	}
	if compare := captureOutput(func() { showCompare() }); strings.Contains(compare, "192.0.2.10") || !strings.Contains(compare, "192.0.2.12") {
		t.Fatalf("the commit confirmed restore or another user's commit must not come back as a change of ours:\n%s", compare)
	}
}

func TestLeavingConfigurationModeCleanlyForgetsTheCandidate(t *testing.T) {
	newTestSession(t, []string{"set system ntp server 192.0.2.10"})
	hasUnsavedChanges = false
	captureOutput(leaveConfigurationMode)
	if configSession.Open() {
		t.Fatal("a configuration session without changes must be closed when leaving configuration mode")
	}

	configSession.Begin([]string{"set system ntp server 192.0.2.11"})
	if configSession.Count() != 0 {
		t.Fatalf("configure after a commit elsewhere must start from the running config:\n%s", configSession.Compare())
	}
}

func TestAFailedCommitIsComparedWithWhatTheSystemHas(t *testing.T) {
	newTestSession(t, nil)
	useTestCommitGeneration(t)
	useTestTailFiles(t)
	fake := useFakeDataplane(t)
	fake.fail["set interface state wg9 up"] = "set interface state: unknown interface `wg9'"

	stageConfigStatement("set system ntp server 192.0.2.10")
	stageConfigStatement("set interface state wg9 up")
	os.WriteFile(chronyConfigFiles[0], []byte("server 192.0.2.10 iburst\n"), 0644)
	if applied := captureOutput(func() { applyCandidate() }); !strings.Contains(applied, "statements failed") {
		t.Fatalf("the commit must fail:\n%s", applied)
	}
	if got := configSession.Compare(); got != "+  set interface state wg9 up\n" {
		t.Fatalf("the NTP server already reached chrony.conf, only what the system lacks may stay pending:\n%s", got)
	}

	configSession.Discard()
	if got := strings.Join(configSession.Candidate(), "|"); !strings.Contains(got, "set system ntp server 192.0.2.10") {
		t.Fatalf("rollback 0 after a failed commit must keep what was applied, so it can be deleted: %q", got)
	}
}

func TestRollbackHelpListsTheCommitPoints(t *testing.T) {
	newTestSession(t, nil)
	previous := rollbackDir
	t.Cleanup(func() { rollbackDir = previous })
	rollbackDir = t.TempDir()
	for index, comment := range []string{"BGP AS205018", ""} {
		point := filepath.Join(rollbackDir, strconv.Itoa(index))
		os.Mkdir(point, 0755)
		os.WriteFile(point+".user", []byte("floofos"), 0644)
		if comment != "" {
			os.WriteFile(point+".comment", []byte(comment), 0644)
		}
	}

	output := captureOutput(func() { showHelp("rollback ?") })
	for _, want := range []string{"<cr>", "0 ", "by floofos, BGP AS205018", "1 "} {
		if !strings.Contains(output, want) {
			t.Errorf("rollback ? must list the commit points, missing %q:\n%s", want, output)
		}
	}
}

func TestRollbackLoadsAnEarlierCommitIntoTheCandidate(t *testing.T) {
	newTestSession(t, []string{"set hostname CORE-ROUTER-JKT", "set interface state ge-1-0 up", "set system ntp server 192.0.2.10"})
	useTestTailFiles(t)
	previousDir, previousVppcfg := rollbackDir, vppcfgConfigFile
	t.Cleanup(func() { rollbackDir, vppcfgConfigFile, pendingVPPRestore = previousDir, previousVppcfg, "" })
	rollbackDir = t.TempDir()
	vppcfgConfigFile = filepath.Join(t.TempDir(), "vppcfg.vpp")
	os.WriteFile(vppcfgConfigFile, []byte("lcp create ge-1-0 host-if ge-1-0\n"), 0644)

	point := filepath.Join(rollbackDir, "3")
	os.MkdirAll(point, 0755)
	os.WriteFile(filepath.Join(point, "running.conf"), []byte("set hostname EDGE-OLD\nset system ntp server 192.0.2.99\nset interface state ge-1-0 down\n"), 0600)

	output := captureOutput(func() { executeFloofOS("rollback 3") })
	want := "-  set hostname CORE-ROUTER-JKT\n+  set hostname EDGE-OLD\n-  set system ntp server 192.0.2.10\n+  set system ntp server 192.0.2.99\n"
	if got := configSession.Compare(); got != want || !strings.Contains(output, "load complete") || pendingVPPRestore != "" {
		t.Fatalf("rollback 3 must only load the candidate, got:\n%s\noutput:\n%s", got, output)
	}
	if data, _ := os.ReadFile(vppcfgConfigFile); string(data) != "lcp create ge-1-0 host-if ge-1-0\n" {
		t.Fatal("nothing may be written before commit")
	}

	captureOutput(func() { executeFloofOS("rollback 0") })
	if configSession.Count() != 0 {
		t.Fatalf("rollback 0 must discard a loaded rollback:\n%s", configSession.Compare())
	}

	os.WriteFile(filepath.Join(point, "vppcfg.vpp"), []byte("lcp create ge-1-0 host-if ge-1-0\ncreate loopback interface instance 0\n"), 0644)
	output = captureOutput(func() { executeFloofOS("rollback 3") })
	if pendingVPPRestore != point || !strings.Contains(output, "commit loads it for the next reboot") || !strings.Contains(captureOutput(showCompare), "#  interface configuration of") {
		t.Fatalf("a different interface configuration must wait for commit:\n%s", output)
	}
	loadPendingVPPRestore()
	if data, _ := os.ReadFile(vppcfgConfigFile); !strings.Contains(string(data), "create loopback interface instance 0") || !vppRestorePending() {
		t.Fatalf("commit must load the interface configuration for the next reboot: %s", data)
	}
}

func TestEveryCommitPointKeepsItsStatements(t *testing.T) {
	newTestSession(t, nil)
	previous := rollbackDir
	t.Cleanup(func() { rollbackDir = previous })
	rollbackDir = t.TempDir()

	createAutoBackup("first")
	data, err := os.ReadFile(filepath.Join(rollbackDir, "0", "running.conf"))
	if err != nil || !strings.Contains(string(data), "set hostname CORE-ROUTER-JKT") {
		t.Fatalf("running.conf of the commit point: %q %v", data, err)
	}
	if info, _ := os.Stat(filepath.Join(rollbackDir, "0", "running.conf")); info.Mode().Perm() != 0600 {
		t.Fatalf("running.conf holds password hashes, mode %v", info.Mode().Perm())
	}
}
