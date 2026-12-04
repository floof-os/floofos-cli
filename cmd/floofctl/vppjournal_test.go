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
	"fmt"
	"github.com/floof-os/floofos-cli/internal/config"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type fakePeer struct {
	ifname string
	key    string
}

type fakeDataplane struct {
	interfaces map[string]bool
	peers      map[int]fakePeer
	commands   []string
	fail       map[string]string
}

func (f *fakeDataplane) run(args ...string) string {
	command := strings.Join(args, " ")
	switch command {
	case "show interface":
		names := []string{"local0"}
		for name := range f.interfaces {
			names = append(names, name)
		}
		sort.Strings(names)
		output := "              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count\n"
		for index, name := range names {
			output += fmt.Sprintf("%-33s %d      down          0/0/0/0\n", name, index)
		}
		return output
	case "show wireguard interface":
		var output string
		for name := range f.interfaces {
			if strings.HasPrefix(name, "wg") {
				output += fmt.Sprintf("[0] %s src:192.0.2.1 port:51820 private-key:GENERATED= 0011 public-key:PUBLIC= 2233 mac-key: 4455\n", name)
			}
		}
		return output
	case "show wireguard peer":
		var output string
		for index, peer := range f.peers {
			output += fmt.Sprintf("[%d] endpoint:[192.0.2.1:51820->198.51.100.2:51820] %s keep-alive:25 flags: 1, api-clients count: 0\n  adj: 3\n  public key:%s 0a0b\n  allowed-ips: 10.0.0.0/24\n", index, peer.ifname, peer.key)
		}
		return output
	}

	f.commands = append(f.commands, command)
	if message, found := f.fail[command]; found {
		return message
	}
	switch {
	case args[0] == "wireguard" && args[1] == "create":
		name := "wg0"
		for index := 0; f.interfaces[name]; index++ {
			name = fmt.Sprintf("wg%d", index+1)
		}
		f.interfaces[name] = true
		return name + "\n"
	case args[0] == "wireguard" && args[1] == "delete":
		delete(f.interfaces, args[2])
		for index, peer := range f.peers {
			if peer.ifname == args[2] {
				delete(f.peers, index)
			}
		}
	case strings.HasPrefix(command, "wireguard peer add "):
		key := ""
		for index := range args {
			if args[index] == "public-key" {
				key = args[index+1]
			}
		}
		f.peers[len(f.peers)] = fakePeer{ifname: args[3], key: key}
	case strings.HasPrefix(command, "wireguard peer remove "):
		var index int
		fmt.Sscanf(args[3], "%d", &index)
		delete(f.peers, index)
	case strings.HasPrefix(command, "create interface memif "):
		f.interfaces["memif0/"+tokenAfter(args, "id", "0")] = true
	case strings.HasPrefix(command, "delete interface memif "):
		delete(f.interfaces, args[3])
	case strings.HasPrefix(command, "create gre tunnel ") && !hasToken(args, "del"):
		f.interfaces[fmt.Sprintf("gre%d", len(f.interfaces))] = true
	}
	return ""
}

func useFakeDataplane(t *testing.T) *fakeDataplane {
	t.Helper()
	fake := &fakeDataplane{interfaces: map[string]bool{"ge-1-0": true}, peers: map[int]fakePeer{}, fail: map[string]string{}}
	previous := vppctl
	t.Cleanup(func() { vppctl = previous })
	vppctl = fake.run
	return fake
}

func useTestTailFiles(t *testing.T) {
	t.Helper()
	previous := []string{tailVppFile, headVppFile, vppRestoreMarker}
	previousPending := pendingVPPChanges
	t.Cleanup(func() {
		tailVppFile, headVppFile, vppRestoreMarker = previous[0], previous[1], previous[2]
		pendingVPPChanges = previousPending
	})

	scratch := t.TempDir()
	tailVppFile = filepath.Join(scratch, "tail.vpp")
	headVppFile = filepath.Join(scratch, "head.vpp")
	vppRestoreMarker = filepath.Join(scratch, "run", "vpp-restore-pending")
	pendingVPPChanges = nil
	if err := os.WriteFile(headVppFile, []byte("lcp default netns dataplane\nlcp lcp-sync on\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vppcfgDumpFile, []byte("interfaces:\n  ge-1-0:\n    mtu: 9000\n    sub-interfaces:\n      100:\n        mtu: 9000\nloopbacks:\n  loop0:\n    mtu: 9000\n"), 0644); err != nil {
		t.Fatal(err)
	}
}

func runVPPLines(t *testing.T, lines ...string) string {
	t.Helper()
	return captureOutput(func() {
		for _, line := range lines {
			processCommandInstantHelp(line)
		}
	})
}

func savedTail(t *testing.T) ([]string, []string) {
	t.Helper()
	notes, err := saveTailCommands()
	if err != nil {
		t.Fatal(err)
	}
	content := fileContent(tailVppFile)
	if !strings.HasPrefix(content, tailVppHeader+"\n") {
		t.Fatalf("tail.vpp must start with the comment header, VPP refuses to exec an empty file:\n%s", content)
	}
	return readTailJournal(), notes
}

func TestVPPConfigCommandsAreSavedInTheOrderTheyRan(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	useFakeDataplane(t)

	runVPPLines(t,
		"wireguard create listen-port 51820 generate-key src 192.0.2.1",
		"wireguard peer add wg0 public-key PEERKEY= endpoint 198.51.100.2 allowed-ip 10.0.0.0/24 dst-port 51820 persistent-keepalive 25",
		"ip route add 10.10.0.0/16 via 10.0.0.2 wg0",
		"lcp lcp-sync on",
		"show interface",
		"lcp create ge-1-0.100 host-if ge-1-0.100",
	)
	for _, statement := range []string{
		"set interface state wg0 up",
		"set interface ip address wg0 10.0.0.1/31",
		"set interface ip address ge-1-0 172.16.0.1/24",
		"set acl-plugin acl permit src 0.0.0.0/0 dst 0.0.0.0/0 tag mine",
	} {
		runVPPConfigCommand(strings.Fields(statement))
	}

	journal, notes := savedTail(t)
	want := []string{
		"wireguard create listen-port 51820 private-key GENERATED= src 192.0.2.1 instance 0",
		"wireguard peer add wg0 public-key PEERKEY= endpoint 198.51.100.2 allowed-ip 10.0.0.0/24 dst-port 51820 persistent-keepalive 25",
		"ip route add 10.10.0.0/16 via 10.0.0.2 wg0",
		"set interface state wg0 up",
		"set interface ip address wg0 10.0.0.1/31",
	}
	if strings.Join(journal, "\n") != strings.Join(want, "\n") {
		t.Fatalf("tail.vpp\n--- got\n%s\n--- want\n%s", strings.Join(journal, "\n"), strings.Join(want, "\n"))
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "set acl-plugin acl") || !strings.Contains(notes[0], "set firewall filter") {
		t.Fatalf("raw ACLs must be reported as not saved: %v", notes)
	}
	if len(pendingVPPChanges) != 0 {
		t.Fatalf("saving must clear the pending commands: %v", pendingVPPChanges)
	}

	config := buildConfiguration()
	if !strings.Contains(config, "wireguard create listen-port 51820 private-key GENERATED= src 192.0.2.1 instance 0\n!\nwireguard peer add wg0") {
		t.Fatalf("running config must list the saved commands in order:\n%s", config)
	}
}

func TestVPPJournalDropsADeletedInterfaceAndEverythingOnIt(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	fake := useFakeDataplane(t)

	runVPPLines(t,
		"wireguard create listen-port 51820 private-key KEY0= src 192.0.2.1",
		"wireguard create listen-port 51821 private-key KEY1= src 192.0.2.1",
		"wireguard peer add wg0 public-key PEER0= endpoint 198.51.100.2 allowed-ip 10.0.0.0/24 dst-port 51820",
		"wireguard peer add wg1 public-key PEER1= endpoint 198.51.100.3 allowed-ip 10.1.0.0/24 dst-port 51821",
		"ip route add 10.10.0.0/16 via 10.0.0.2 wg0",
	)
	runVPPConfigCommand(strings.Fields("set interface state wg0 up"))
	runVPPConfigCommand(strings.Fields("set interface state wg1 up"))
	savedTail(t)

	runVPPLines(t, "wireguard peer remove 1")
	if journal, _ := savedTail(t); strings.Contains(strings.Join(journal, "\n"), "PEER1=") || len(journal) != 6 {
		t.Fatalf("removing peer 1 must drop exactly its peer add:\n%s", strings.Join(journal, "\n"))
	}

	runVPPLines(t, "wireguard delete wg0")
	journal, _ := savedTail(t)
	want := []string{
		"wireguard create listen-port 51821 private-key KEY1= src 192.0.2.1 instance 1",
		"set interface state wg1 up",
	}
	if strings.Join(journal, "\n") != strings.Join(want, "\n") {
		t.Fatalf("deleting wg0 must drop its create, peers, routes and state, and keep wg1 pinned to instance 1\n--- got\n%s\n--- want\n%s", strings.Join(journal, "\n"), strings.Join(want, "\n"))
	}
	if fake.interfaces["wg0"] {
		t.Fatal("the fake dataplane still has wg0")
	}
}

func TestVPPJournalKeepsUnpinnedHistoryInOrder(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	fake := useFakeDataplane(t)
	fake.interfaces["wg0"] = true
	if err := writeTailJournal([]string{"wireguard create listen-port 51820 private-key OLD= src 192.0.2.1", "set interface state wg0 up"}); err != nil {
		t.Fatal(err)
	}

	runVPPLines(t, "wireguard delete wg0")
	journal, _ := savedTail(t)
	if journal[len(journal)-1] != "wireguard delete wg0" || len(journal) != 3 {
		t.Fatalf("an interface whose create has no instance must be deleted by replaying the delete:\n%s", strings.Join(journal, "\n"))
	}
}

func TestVPPJournalCancelsInversesOnlyWhenNothingDependsOnThem(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	useFakeDataplane(t)
	if err := writeTailJournal([]string{
		"ip route add 10.20.0.0/16 via 10.0.0.2",
		"ip table add 10",
		"set interface ip table wg0 10",
		"set interface state wg0 up",
	}); err != nil {
		t.Fatal(err)
	}

	runVPPLines(t,
		"ip route add 10.20.0.0/16 via 10.0.0.2",
		"ip route del 10.20.0.0/16 via 10.0.0.2",
		"ip table del 10",
		"lcp lcp-sync off",
		"ip route del 192.0.2.0/24 via 9.9.9.9",
	)
	runVPPConfigCommand(strings.Fields("set interface state wg0 down"))

	journal, _ := savedTail(t)
	want := []string{
		"ip table add 10",
		"set interface ip table wg0 10",
		"ip table del 10",
		"lcp lcp-sync off",
	}
	if strings.Join(journal, "\n") != strings.Join(want, "\n") {
		t.Fatalf("tail.vpp\n--- got\n%s\n--- want\n%s", strings.Join(journal, "\n"), strings.Join(want, "\n"))
	}
}

func TestVPPJournalNeverSavesWhatVppcfgOrTheBootOrderOwns(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	useFakeDataplane(t)

	for _, statement := range []string{
		"create loopback interface instance 5",
		"set interface mtu 9000 ge-1-0",
		"set interface mtu ip4 1400 ge-1-0",
		"set interface ip table ge-1-0.100 10",
		"lcp delete ge-1-0.100",
		"set interface rx-mode ge-1-0 polling",
	} {
		runVPPConfigCommand(strings.Fields(statement))
	}
	runVPPLines(t, "delete ipip tunnel sw_if_index 7")

	journal, notes := savedTail(t)
	want := []string{"set interface mtu ip4 1400 ge-1-0", "set interface rx-mode ge-1-0 polling"}
	if strings.Join(journal, "\n") != strings.Join(want, "\n") {
		t.Fatalf("tail.vpp\n--- got\n%s\n--- want\n%s", strings.Join(journal, "\n"), strings.Join(want, "\n"))
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "set interface ip table ge-1-0.100 10") {
		t.Fatalf("a table change on an interface vppcfg addresses must be reported: %v", notes)
	}
}

func TestFailedVPPCommandsAreNotSaved(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	fake := useFakeDataplane(t)
	fake.fail["set interface state wg9 up"] = "set interface state: unknown interface `wg9'"
	fake.fail["wireguard create listen-port 1 src 192.0.2.1"] = "wireguard create: wireguard interface create failed"

	lastCommandFailed = false
	runVPPLines(t, "wireguard create listen-port 1 src 192.0.2.1")
	captureOutput(func() { runVPPConfigCommand(strings.Fields("set interface state wg9 up")) })
	if !lastCommandFailed {
		t.Fatal("a VPP error must mark the command as failed")
	}
	if journal, _ := savedTail(t); len(journal) != 0 {
		t.Fatalf("failed commands were saved: %v", journal)
	}
}

func TestPendingVPPCommandsShowInCompareAndPrompt(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	useFakeDataplane(t)

	runVPPLines(t, "ip route add 10.30.0.0/16 via 10.0.0.2")
	if got := getPrompt(); got != "irsyad@CORE-ROUTER-JKT[1]# " {
		t.Fatalf("prompt = %q, the route is not committed yet", got)
	}
	if compare := captureOutput(showCompare); !strings.Contains(compare, "+  ip route add 10.30.0.0/16 via 10.0.0.2") {
		t.Fatalf("show compare must list the pending VPP command:\n%s", compare)
	}
	if strings.Contains(buildConfiguration(), "10.30.0.0/16") {
		t.Fatal("running config must only list committed VPP commands")
	}
}

func TestVPPDeletesAreStagedAndFloofOSDeletesWarn(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)

	if !stageConfigStatement("delete interface memif memif0/0") {
		t.Fatal("a VPP delete must be staged")
	}
	if got := configSession.Candidate(); len(got) != 1 || got[0] != "delete interface memif memif0/0" {
		t.Fatalf("a VPP delete must be kept in the candidate until commit: %v", got)
	}
	if pending, _ := pendingStatements(); len(pending) != 1 || pending[0] != "delete interface memif memif0/0" {
		t.Fatalf("commit must run the VPP delete: %v", pending)
	}

	if output := captureOutput(func() { stageConfigStatement("delete system ntp") }); !strings.Contains(output, "warning: statement not found") {
		t.Fatalf("a delete that matches nothing must say so: %q", output)
	}
}

func TestVPPStatementsApplyInTheOrderTheyWereTyped(t *testing.T) {
	newTestSession(t, nil)
	typed := []string{
		"create gre tunnel src 192.0.2.1 dst 192.0.2.2",
		"set interface ip table gre0 10",
		"set interface ip address gre0 10.0.0.1/31",
		"set interface state gre0 up",
	}
	for _, line := range typed {
		configSession.Stage(line)
	}
	pending, _ := pendingStatements()
	if strings.Join(pending, "\n") != strings.Join(typed, "\n") {
		t.Fatalf("apply order\n--- got\n%s\n--- want\n%s", strings.Join(pending, "\n"), strings.Join(typed, "\n"))
	}
}

func TestRestoredInterfaceConfigWaitsForTheReboot(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	pendingVPPChanges = []vppChange{{command: "ip route add 10.40.0.0/16 via 10.0.0.2"}}

	markVPPRestore()
	if !vppRestorePending() || len(pendingVPPChanges) != 0 {
		t.Fatal("a restore must be marked for the next commit and drop the commands typed before it")
	}
}

func TestCommitBringsLoopbacksUpLikeVppcfgDoes(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	fake := useFakeDataplane(t)
	fake.interfaces["loop0"] = true

	output := captureOutput(func() { raiseLoopbacks(nil) })
	if !hasCommand(fake.commands, "set interface state loop0 up") || output != "" {
		t.Fatalf("a loopback vppcfg saves as up must come up at commit, ran %v:\n%s", fake.commands, output)
	}

	fake.commands = nil
	output = captureOutput(func() {
		raiseLoopbacks([]config.Change{{Kind: config.ChangeAdded, New: "set interface state loop0 down"}})
	})
	if !strings.Contains(output, "loop0 stays up") {
		t.Fatalf("taking a loopback down must explain that vppcfg keeps it up:\n%s", output)
	}
}

func hasCommand(commands []string, want string) bool {
	for _, command := range commands {
		if command == want {
			return true
		}
	}
	return false
}

func TestDeletedMemifInterfacesLeaveTheJournal(t *testing.T) {
	newTestSession(t, nil)
	useTestTailFiles(t)
	useFakeDataplane(t)

	commit := func(lines ...string) []string {
		runVPPLines(t, lines...)
		captureOutput(func() { applyCandidate() })
		configSession.Committed(configSession.Candidate())
		journal, _ := savedTail(t)
		return journal
	}

	if journal := commit("create interface memif id 7 master", "set interface state memif0/7 up"); strings.Join(journal, "|") != "create interface memif id 7 master|set interface state memif0/7 up" {
		t.Fatalf("journal: %v", journal)
	}
	if journal := commit("delete interface memif memif0/7"); len(journal) != 0 {
		t.Fatalf("a deleted memif must not be created again at boot: %v", journal)
	}
}
