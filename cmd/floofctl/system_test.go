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

	"github.com/floof-os/floofos-cli/internal/config"
)

const testPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIeA7QMkXHAKmL+64NNLzbqxCEBfx8i9rTrJ9yJa7wR4 bob@laptop"

func TestNameServersAreManagedInResolvConf(t *testing.T) {
	previous := resolvConfFile
	t.Cleanup(func() { resolvConfFile = previous })
	resolvConfFile = filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(resolvConfFile, []byte("search example.net\nnameserver 192.0.2.53\noptions edns0\n"), 0644)

	setNameServer([]string{"2001:db8::53"})
	setNameServer([]string{"192.0.2.53"})
	if got := strings.Join(nameServers(), " "); got != "192.0.2.53 2001:db8::53" {
		t.Fatalf("name servers = %s", got)
	}

	deleteNameServer([]string{"192.0.2.53"})
	data, _ := os.ReadFile(resolvConfFile)
	if string(data) != "search example.net\noptions edns0\nnameserver 2001:db8::53\n" {
		t.Fatalf("resolv.conf:\n%s", data)
	}

	deleteNameServer(nil)
	if len(nameServers()) != 0 {
		t.Fatalf("name servers left: %v", nameServers())
	}

	if output := captureOutput(func() { setNameServer([]string{"dns.example.net"}) }); !strings.HasPrefix(output, "error: invalid name server") {
		t.Fatalf("hostname accepted as name server: %q", output)
	}
}

func TestStagingRejectsBadKeysAndCommunities(t *testing.T) {
	newTestSession(t, nil)
	resetHelpCache()

	for statement, want := range map[string]string{
		`set system login user bob ssh-key "ssh-ed25519 AAAAbm90LWEta2V5 bob@laptop"`: "invalid ssh-key",
		`set system login user bob ssh-key "ssh-dss AAAA bob@laptop"`:                 "invalid ssh-key",
		`set service snmp community "pub lic"`:                                        "invalid community",
	} {
		if message, ok := validateStatement(statement); ok || !strings.Contains(message, want) {
			t.Errorf("%s: ok=%v message %q, want %q", statement, ok, message, want)
		}
	}

	for _, statement := range []string{
		`set system login user bob ssh-key "` + testPublicKey + `"`,
		`set system login user bob password secret`,
		"set service snmp community n0c-ro",
		"set system logging host 192.0.2.10 transport tcp",
		"set system logging audit disable",
		"set system name-server 192.0.2.53",
		"delete system ntp server 192.0.2.123",
	} {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("%s rejected: %s", statement, message)
		}
	}
}

func TestRemovingOneSSHKeyKeepsTheUser(t *testing.T) {
	key := `set system login user bob ssh-key "` + testPublicKey + `"`
	kept := []string{"set system login user bob class operator", `set system login user bob password "$6$abc"`}
	changes := config.Diff(append(append([]string{}, kept...), key), kept)
	pending, unsupported := orderedStatements(changes, kept)
	if len(unsupported) > 0 || len(pending) != 1 || pending[0] != `delete system login user bob ssh-key "`+testPublicKey+`"` {
		t.Fatalf("pending %q, unsupported %q", pending, unsupported)
	}

	changes = config.Diff(append(append([]string{}, kept...), key), nil)
	pending, _ = orderedStatements(changes, nil)
	if len(pending) != 1 || pending[0] != "delete system login user bob" {
		t.Fatalf("removing the whole user: %q", pending)
	}
}

func TestCandidateProblemsCoverLoggingAndSNMP(t *testing.T) {
	problems := candidateProblems([]string{
		"set system logging host 192.0.2.10",
		"set system logging host 192.0.2.10 transport tcp",
		"set system logging host 192.0.2.10 source-address 198.51.100.1",
		`set service snmp location "Jakarta DC1"`,
	})
	want := []string{
		"system logging host 192.0.2.10: source-address only works with transport udp",
		"service snmp location needs a community, set service snmp community <STRING> to enable the agent",
	}
	if strings.Join(problems, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems\n--- got\n%s\n--- want\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}

	if problems := candidateProblems([]string{"set service snmp community n0c", `set service snmp location "DC1"`, "set system logging host 192.0.2.10 source-address 198.51.100.1"}); len(problems) > 0 {
		t.Fatalf("unexpected problems %v", problems)
	}
}

func TestSystemDeletesAreHandledByFloofOS(t *testing.T) {
	for _, line := range []string{"delete system logging", "delete system name-server", "delete system ntp server 192.0.2.123", "delete hostname", "delete system login user bob ssh-key"} {
		if !isFloofOSCommand(line) {
			t.Errorf("%s would be sent to VPP", line)
		}
	}
}

func TestLoginSessionsAreReadFromWho(t *testing.T) {
	previous := whoBinary
	t.Cleanup(func() { whoBinary = previous })
	whoBinary = filepath.Join(t.TempDir(), "who")
	script := "#!/bin/sh\nprintf 'root     pts/0        2026-11-27 19:09 00:05        12345 (188.33.18.236)\\nfloofos  ttyS0        2026-11-27 18:01   .           811\\n'\n"
	os.WriteFile(whoBinary, []byte(script), 0755)

	sessions := loginSessions()
	if len(sessions) != 2 {
		t.Fatalf("sessions = %+v", sessions)
	}
	if got := sessions[0]; got.user != "root" || got.tty != "pts/0" || got.since != "2026-11-27 19:09" || got.idle != "00:05" || got.from != "188.33.18.236" {
		t.Fatalf("ssh session = %+v", got)
	}
	if got := sessions[1]; got.from != "console" || got.idle != "active" {
		t.Fatalf("console session = %+v", got)
	}
}

func TestRebootReportsFailuresAndFallsBack(t *testing.T) {
	newTestSession(t, nil)
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "fail"), []byte("#!/bin/sh\necho 'Failed to connect to bus' >&2\nexit 1\n"), 0755)
	os.WriteFile(filepath.Join(bin, "ok"), []byte("#!/bin/sh\necho rebooted > \""+filepath.Join(bin, "done")+"\"\n"), 0755)
	previous := rebootCommands
	t.Cleanup(func() { rebootCommands = previous })
	rebootCommands = [][]string{{filepath.Join(bin, "fail")}, {filepath.Join(bin, "ok")}}

	output := captureOutput(func() { rebootSystem(func() (string, error) { return "y\n", nil }) })
	if !strings.Contains(output, "failed: exit status 1") || !strings.Contains(output, "Failed to connect to bus") {
		t.Fatalf("a failing reboot command must be reported:\n%s", output)
	}
	if _, err := os.Stat(filepath.Join(bin, "done")); err != nil {
		t.Fatal("the second reboot command must run when the first fails")
	}

	configSession.Stage("set hostname EDGE-1")
	output = captureOutput(func() { rebootSystem(func() (string, error) { return "n\n", nil }) })
	if !strings.Contains(output, "warning: 1 uncommitted change") || !strings.Contains(output, "Reboot cancelled") {
		t.Fatalf("uncommitted changes must be pointed out before a reboot:\n%s", output)
	}
}

func TestBGPPeersMatchOnlyTheirOwnBIRDSessions(t *testing.T) {
	protocols := `Name       Proto      Table      State  Since         Info
device1    Device     ---        up     2026-11-28
static4    Static     master4    up     2026-11-28
UP1_AS174_v4 BGP      ---        up     2026-11-28    Established
UP1_AS174_v6 BGP      ---        up     2026-11-28    Established
UP10_AS6939_v4 BGP    ---        up     2026-11-28    Established
IBGPCYBER_AS64512_v4_1 BGP  ---  up     2026-11-28    Established
`
	if got := strings.Join(peerProtocols("UP1", protocols), " "); got != "UP1_AS174_v4 UP1_AS174_v6" {
		t.Fatalf("peer UP1 matched %q, it must never touch UP10 or other protocols", got)
	}
	if got := strings.Join(peerProtocols("ibgp-cyber", protocols), " "); got != "IBGPCYBER_AS64512_v4_1" {
		t.Fatalf("peer ibgp-cyber matched %q", got)
	}
	if output := captureOutput(func() { peerProtocols("A", protocols) }); !strings.Contains(output, "error: BGP peer 'A' has no BIRD session") {
		t.Fatalf("a peer without a session must not match device1 or static4:\n%s", output)
	}
}

func TestHostnamesFollowRFC1123AndUpdateTheHostsFile(t *testing.T) {
	for _, name := range []string{"edge_1", "-edge", "edge-", "edge.example", strings.Repeat("a", 64), ""} {
		if hostnameProblem(name) == "" {
			t.Errorf("hostname %q must be refused", name)
		}
	}
	if hostnameProblem("CORE-ROUTER-JKT") != "" {
		t.Fatal("a valid hostname was refused")
	}

	newTestSession(t, nil)
	if output := captureOutput(func() { stageConfigStatement("set hostname edge_1") }); !strings.Contains(output, "invalid hostname") || configSession.Count() != 0 {
		t.Fatalf("an invalid hostname must be refused when typed:\n%s", output)
	}

	previous := hostsFile
	t.Cleanup(func() { hostsFile = previous })
	hostsFile = filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(hostsFile, []byte("127.0.0.1   localhost\n127.0.1.1   floofos\n\n::1         localhost\n"), 0644)
	if err := updateHostsFile("EDGE-1"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(hostsFile); string(got) != "127.0.0.1   localhost\n127.0.1.1\tEDGE-1\n\n::1         localhost\n" {
		t.Fatalf("hosts file:\n%s", got)
	}
}

func TestNTPPoolsAreShownAndCanBeDeleted(t *testing.T) {
	previous := chronyConfigFiles
	t.Cleanup(func() { chronyConfigFiles = previous })
	chronyConfigFiles = []string{filepath.Join(t.TempDir(), "chrony.conf")}
	os.WriteFile(chronyConfigFiles[0], []byte("pool 2.debian.pool.ntp.org iburst\nserver 192.0.2.123 iburst\ndriftfile /var/lib/chrony/chrony.drift\n"), 0644)

	if got := strings.Join(ntpServers(), " "); got != "2.debian.pool.ntp.org 192.0.2.123" {
		t.Fatalf("running config must show the Debian pool too: %s", got)
	}
	deleteNTPServer([]string{"server", "2.debian.pool.ntp.org"})
	if got, _ := os.ReadFile(chronyConfigFiles[0]); strings.Contains(string(got), "pool ") || !strings.Contains(string(got), "server 192.0.2.123") {
		t.Fatalf("chrony.conf:\n%s", got)
	}
}

func TestSetSystemClockRunsWhenTyped(t *testing.T) {
	newTestSession(t, nil)
	if stageConfigStatement("set system clock 2026-11-29 10:00:00") {
		t.Fatal("setting the clock is an action, it must not wait for commit with a stale time")
	}
}

func TestCommitCommentsWithSpacesNeedQuotes(t *testing.T) {
	newTestSession(t, nil)
	if output := captureOutput(func() { executeFloofOS("commit comment upgrade to v2") }); !strings.Contains(output, "unknown input `to?'") {
		t.Fatalf("an unquoted comment with spaces must be refused instead of cut to one word:\n%s", output)
	}
}

func TestTracerouteRefusesUnknownWords(t *testing.T) {
	for line, want := range map[string]string{
		"traceroute 192.0.2.1 xyz":    "unknown input `xyz?'",
		"traceroute 192.0.2.1 source": "error: missing value after source",
	} {
		if output := captureOutput(func() { executeTraceroute(strings.Fields(line)) }); !strings.Contains(output, want) {
			t.Errorf("%s: want %q, got:\n%s", line, want, output)
		}
	}
}

func TestEachCLISessionIsListedOnce(t *testing.T) {
	previous := whoBinary
	t.Cleanup(func() { whoBinary = previous })
	whoBinary = filepath.Join(t.TempDir(), "who")
	script := "#!/bin/sh\nprintf '" +
		"floofos  tty1         2026-12-01 17:46  old         1327\\n" +
		"floofos  pts/0        2026-12-01 17:46  old         1327\\n" +
		"floofos  pts/1        2026-12-03 19:23 01:34      359296 (188.33.18.87)\\n" +
		"floofos  pts/2        2026-12-03 19:23   .        359313 (188.33.18.87)\\n'\n"
	os.WriteFile(whoBinary, []byte(script), 0755)

	previousProc := procDirectory
	t.Cleanup(func() { procDirectory = previousProc })
	procDirectory = t.TempDir()
	for pid, stat := range map[int]string{1327: "1327 (sudo) S 900", 359296: "359296 (sshd) S 700", 359313: "359313 (sudo) S 359296"} {
		os.MkdirAll(filepath.Join(procDirectory, strconv.Itoa(pid)), 0755)
		os.WriteFile(filepath.Join(procDirectory, strconv.Itoa(pid), "stat"), []byte(stat+" 0 0"), 0644)
	}

	sessions := loginSessions()
	if len(sessions) != 2 {
		t.Fatalf("the pty sudo opens for the CLI must not count as another session: %+v", sessions)
	}
	if sessions[0].tty != "tty1" || sessions[1].tty != "pts/1" || sessions[1].idle != "active" || sessions[1].from != "188.33.18.87" {
		t.Fatalf("each session keeps its login tty and the idle time of the CLI: %+v", sessions)
	}
}

func TestTheLoginTTYIsTheOneBeforeSudo(t *testing.T) {
	previous := loginTerminal
	t.Cleanup(func() { loginTerminal = previous })
	for given, want := range map[string]string{"/dev/pts/1": "pts/1", "/dev/tty1": "tty1", "/dev/pts/6 (deleted)": "pts/6", "pipe:[3289998]": ""} {
		loginTerminal = given
		if got := loginTTY(); got != want {
			t.Errorf("login tty %q read as %q, want %q", given, got, want)
		}
	}
}

func TestClearBGPRefusesUnknownWordsLikeFloofOS(t *testing.T) {
	for line, want := range map[string]string{
		"clear bgp peer UP1 xyz":       "unknown input `xyz?'",
		"clear bgp peer UP1 soft xyz":  "unknown input `xyz?'",
		"clear bgp neighbor 192.0.2.1": "unknown input `neighbor?'",
		"clear bgp peer UP1":           "Usage: clear bgp peer <NAME> soft|hard",
	} {
		output := captureOutput(func() { handleCustomBIRDCommand(strings.Fields(line)) })
		if !strings.HasPrefix(output, want) {
			t.Errorf("%s: got %q, want %q", line, output, want)
		}
	}
}
