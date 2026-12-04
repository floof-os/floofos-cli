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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/floof-os/floofos-cli/internal/config"
)

func useFakeProcesses(t *testing.T, chain ...string) {
	t.Helper()
	previous := procDirectory
	t.Cleanup(func() { procDirectory = previous })
	procDirectory = t.TempDir()

	pid := os.Getpid()
	for index, name := range chain {
		parent := 9000 + index
		if index == len(chain)-1 {
			parent = 1
		}
		directory := filepath.Join(procDirectory, strconv.Itoa(pid))
		os.MkdirAll(directory, 0755)
		stat := fmt.Sprintf("%d (%s) S %d %d 0 0", pid, name, parent, parent)
		if err := os.WriteFile(filepath.Join(directory, "stat"), []byte(stat), 0644); err != nil {
			t.Fatal(err)
		}
		pid = parent
	}
}

func TestSessionServiceFollowsTheProcessTree(t *testing.T) {
	for want, chain := range map[string][]string{
		"ssh":     {"floof-cli", "sudo", "cli", "sshd"},
		"telnet":  {"floof-cli", "sudo", "cli", "login", "telnetd"},
		"console": {"floof-cli", "sudo", "cli", "login"},
	} {
		useFakeProcesses(t, chain...)
		if got, _ := sessionService(); got != want {
			t.Errorf("%v: session service %q, want %q", chain, got, want)
		}
	}

	useFakeProcesses(t, "floof-cli", "sudo", "cli", "sshd-session")
	if got, _ := sessionService(); got != "ssh" {
		t.Errorf("OpenSSH 9.8 session process read as %q", got)
	}

	useFakeProcesses(t, "floof-cli", "sudo", "weird) name (sshd", "login")
	if got, _ := sessionService(); got != "console" {
		t.Errorf("a process name with parentheses fooled the check: %q", got)
	}

	useFakeProcesses(t, "floof-cli", "sudo", "cli", "login", "telnetd")
	login := filepath.Join(procDirectory, strconv.Itoa(9002), "cmdline")
	if err := os.WriteFile(login, []byte("/bin/login\x00-p\x00-h\x00198.51.100.20\x00bob\x00"), 0644); err != nil {
		t.Fatal(err)
	}
	if service, host := sessionService(); service != "telnet" || host != "198.51.100.20" {
		t.Errorf("telnet session read as %q from %q", service, host)
	}

	if err := os.WriteFile(login, []byte("/bin/login\x00-h\x00::ffff:127.0.0.1\x00noc1\x00"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, host := sessionService(); host != "127.0.0.1" {
		t.Errorf("an IPv4 telnet client must not be shown as an IPv4-mapped IPv6 address: %q", host)
	}
}

func TestLoginServicesDefaultToConsoleAndSSH(t *testing.T) {
	root := &User{Username: "root", Privilege: PrivilegeAdmin, Services: []string{"telnet"}}
	if serviceAllowed(root, "telnet") || !serviceAllowed(root, "ssh") || !serviceAllowed(root, "console") {
		t.Fatal("root logs in on the console and over ssh only")
	}

	bob := &User{Username: "bob", Privilege: PrivilegeOperator}
	if serviceAllowed(bob, "telnet") || !serviceAllowed(bob, "ssh") {
		t.Fatal("a user without services gets console and ssh")
	}

	bob.Services = []string{"telnet"}
	if !serviceAllowed(bob, "telnet") || serviceAllowed(bob, "ssh") || serviceAllowed(bob, "console") {
		t.Fatal("configured services replace the default")
	}

	if got := withService(nil, "telnet", true); strings.Join(got, ",") != "console,ssh,telnet" {
		t.Fatalf("adding a service to the default list: %v", got)
	}
	if got := withService([]string{}, "ssh", true); strings.Join(got, ",") != "ssh" {
		t.Fatalf("the first service of a new user: %v", got)
	}
	if got := withService([]string{"ssh"}, "ssh", false); got == nil || len(got) != 0 {
		t.Fatalf("removing the last service must not fall back to the default: %v", got)
	}
	if fresh := (&User{Username: "carol", Services: []string{}}); serviceAllowed(fresh, "ssh") || serviceAllowed(fresh, "console") {
		t.Fatal("a user whose services were all removed may not log in")
	}
	if got := withService([]string{"console", "ssh", "telnet"}, "ssh", false); strings.Join(got, ",") != "console,telnet" {
		t.Fatalf("removing a service: %v", got)
	}
}

func TestClassesLimitCommands(t *testing.T) {
	previous := currentUser
	t.Cleanup(func() { currentUser = previous })

	cases := []struct {
		privilege UserPrivilege
		allowed   []string
		denied    []string
	}{
		{PrivilegeViewer,
			[]string{"show bgp summary", "ping 192.0.2.1", "traceroute 192.0.2.1", "exit", "clear", "show running-config"},
			[]string{"configure", "clear bgp peer transit-a soft", "clear interfaces", "start shell", "system reboot", "set system time-zone UTC", "commit"}},
		{PrivilegeOperator,
			[]string{"show traffic", "clear bgp peer transit-a soft", "clear interfaces", "ping 192.0.2.1"},
			[]string{"configure", "start shell", "system reboot", "system install", "rollback 1"}},
		{PrivilegeAdmin,
			[]string{"configure", "start shell", "system reboot", "clear bgp peer transit-a hard", "set system time-zone UTC"},
			nil},
	}

	for _, entry := range cases {
		currentUser = &User{Username: "bob", Privilege: entry.privilege}
		for _, command := range entry.allowed {
			if !commandPermitted(strings.Fields(command)) {
				t.Errorf("class %s must be allowed to run %q", className(entry.privilege), command)
			}
		}
		for _, command := range entry.denied {
			if commandPermitted(strings.Fields(command)) {
				t.Errorf("class %s must not run %q", className(entry.privilege), command)
			}
		}
	}
}

func TestDeniedCommandsPrintTheClass(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode
	currentUser = &User{Username: "bob", Privilege: PrivilegeViewer}

	for _, command := range []string{"configure", "clear bgp peer transit-a soft", "start shell"} {
		output := captureOutput(func() { processCommandInstantHelp(command) })
		if strings.TrimSpace(output) != "error: permission denied for class read-only" {
			t.Errorf("%s: %q", command, output)
		}
	}
	if currentMode != OperationalMode {
		t.Fatal("a read-only user entered configuration mode")
	}
}

func TestReadOnlyUsersOnlySeeTheirCommands(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode
	currentUser = &User{Username: "bob", Privilege: PrivilegeViewer}

	root := completionsFor(t, OperationalMode, "")
	assertContains(t, root, "show")
	assertMissing(t, root, "configure")
	assertMissing(t, root, "start")
	assertMissing(t, root, "system")
	if got := completionsFor(t, OperationalMode, "start "); len(got) != 0 {
		t.Fatalf("start completed for a read-only user: %v", got)
	}

	help := captureOutput(func() { showHelp("?") })
	if strings.Contains(help, "configure") || strings.Contains(help, "start") || !strings.Contains(help, "show") {
		t.Fatalf("root help of a read-only user:\n%s", help)
	}
	if got := captureOutput(func() { showHelp("configure ?") }); !strings.Contains(got, "permission denied") {
		t.Fatalf("configure ? for a read-only user: %q", got)
	}

	currentUser = &User{Username: "alice", Privilege: PrivilegeAdmin}
	assertContains(t, completionsFor(t, OperationalMode, ""), "configure")
}

func TestReadOnlyUsersSeeConfigurationWithoutSecrets(t *testing.T) {
	newTestSession(t, nil)
	configuration := "set system login user bob password \"$6$abc$def\"\nset service snmp community n0c-ro\nset hostname edge\n"

	currentUser = &User{Username: "bob", Privilege: PrivilegeViewer}
	shown := viewableConfiguration(configuration)
	if strings.Contains(shown, "$6$abc") || strings.Contains(shown, "n0c-ro") || !strings.Contains(shown, "set hostname edge") {
		t.Fatalf("configuration shown to read-only:\n%s", shown)
	}

	currentUser = &User{Username: "alice", Privilege: PrivilegeAdmin}
	if viewableConfiguration(configuration) != configuration {
		t.Fatal("a super-user sees the configuration as it is")
	}
}

func writeFakeAccounts(t *testing.T, home string) {
	t.Helper()
	scratch := t.TempDir()

	previous := []string{passwdFile, shadowFile, usersFile}
	t.Cleanup(func() { passwdFile, shadowFile, usersFile = previous[0], previous[1], previous[2] })
	passwdFile = filepath.Join(scratch, "passwd")
	shadowFile = filepath.Join(scratch, "shadow")
	usersFile = filepath.Join(scratch, "users.json")

	os.MkdirAll(filepath.Join(home, ".ssh"), 0755)
	os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte(testPublicKey+"\n"), 0600)

	passwd := strings.Join([]string{
		"root:x:0:0:root:/nonexistent-root:/bin/bash",
		"bird:x:110:116::/run/bird:/usr/sbin/nologin",
		"vpp:x:999:999::/home/vpp:/bin/bash",
		"floofos:x:1000:1000::" + home + ":/usr/local/bin/cli",
		"bob:x:1001:1001::/nonexistent-bob:/usr/local/bin/cli",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
	}, "\n") + "\n"
	shadow := "root:$6$root$hash:19000:0:99999:7:::\nfloofos:$6$floof$hash:19000:0:99999:7:::\nbob:!:19000:0:99999:7:::\n"
	users := `{"users":[{"username":"floofos","privilege":15,"created":"system"},{"username":"bob","privilege":10,"created":"2026-11-28 10:00:00","services":["ssh","telnet"]}]}`
	for path, content := range map[string]string{passwdFile: passwd, shadowFile: shadow, usersFile: users} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunningConfigListsLoginUsers(t *testing.T) {
	newTestSession(t, nil)
	writeFakeAccounts(t, t.TempDir())

	want := strings.Join([]string{
		`set system login user root password "$6$root$hash"`,
		"set system login user bob class operator",
		"set system login user bob service ssh",
		"set system login user bob service telnet",
		"set system login user floofos class super-user",
		"set system login user floofos service console",
		"set system login user floofos service ssh",
		`set system login user floofos password "$6$floof$hash"`,
		`set system login user floofos ssh-key "` + testPublicKey + `"`,
	}, "\n")
	if got := strings.Join(loginConfigLines(false), "\n"); got != want {
		t.Fatalf("login lines\n--- got\n%s\n--- want\n%s", got, want)
	}

	full := strings.Join(loginConfigLines(true), "\n")
	for _, line := range []string{"set system login protection enable", "set system login protection max-retry 3", "set system login protection ban-time 600", "set system login protection find-time 600"} {
		if !strings.Contains(full, line) {
			t.Errorf("the full configuration misses %q", line)
		}
	}

	for _, statement := range loginConfigLines(true) {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("rendered statement %q does not validate: %s", statement, message)
		}
	}
}

func TestLoginStatementsAreChecked(t *testing.T) {
	newTestSession(t, nil)
	writeFakeAccounts(t, t.TempDir())
	resetHelpCache()

	for statement, want := range map[string]string{
		"set system login user Bob class operator":         "invalid user name",
		"set system login user vpp class operator":         "vpp is a system account",
		"set system login user root class operator":        "root always has class super-user",
		"set system login user root service telnet":        "root always has class super-user",
		"set system login user bob password abc":           "at least 4 characters",
		`set system login user bob ssh-key "ssh-rsa AAAA"`: "invalid ssh-key",
		"set system login user bob class admin":            "unknown input `admin?'",
		"set system login user bob service ftp":            "unknown input `ftp?'",
		"set system login protection max-retry":            "incomplete",
	} {
		if message, ok := validateStatement(statement); ok || !strings.Contains(message, want) {
			t.Errorf("%s: ok=%v message %q, want %q", statement, ok, message, want)
		}
	}
}

func TestLoginCandidateProblems(t *testing.T) {
	newTestSession(t, nil)
	writeFakeAccounts(t, t.TempDir())
	currentUser = &User{Username: "floofos", Privilege: PrivilegeAdmin}

	active := loginConfigLines(false)
	if problems := loginProblems(active, active); len(problems) > 0 {
		t.Fatalf("the running configuration has problems: %v", problems)
	}

	candidate := []string{
		"set system login user carol password secret",
		"set system login user bob class operator",
		"set system login user bob service ssh",
	}
	want := []string{
		"system login user root: a password is required",
		"system login user carol: a class is required (super-user, operator or read-only)",
		"system login user carol: at least one service is required (console, ssh or telnet)",
		"system login user floofos: you cannot delete the user you are logged in as",
	}
	if got := loginProblems(active, candidate); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems\n--- got\n%s\n--- want\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestLoginDeletesAreSpecific(t *testing.T) {
	newTestSession(t, nil)
	writeFakeAccounts(t, t.TempDir())
	resetHelpCache()

	for _, statement := range []string{
		"delete system login user bob",
		"delete system login user bob class",
		"delete system login user bob password",
		"delete system login user bob service",
		"delete system login user bob service telnet",
		"delete system login user bob ssh-key",
		`delete system login user bob ssh-key "` + testPublicKey + `"`,
		"delete system login protection",
		"delete system login protection max-retry",
	} {
		if message, ok := validateStatement(statement); !ok {
			t.Errorf("%s rejected: %s", statement, message)
		}
	}

	for statement, want := range map[string]string{
		`set system login user bob ssh-key "` + testPublicKey + `"`: `delete system login user bob ssh-key "` + testPublicKey + `"`,
		"set system login user bob service telnet":                  "delete system login user bob service telnet",
		"set system login user bob class operator":                  "delete system login user bob class",
		"set system login protection max-retry 5":                   "delete system login protection max-retry",
		"set system login protection disable":                       "delete system login protection",
	} {
		if got := config.DeleteForm(statement); got != want {
			t.Errorf("DeleteForm(%q) = %q, want %q", statement, got, want)
		}
	}

	help := captureOutput(func() { showHelp("delete system login user bob service ?") })
	if !strings.Contains(help, "ssh") || !strings.Contains(help, "telnet") || strings.Contains(help, "console") {
		t.Fatalf("services offered for deletion:\n%s", help)
	}
}

func TestSingleCommandsRespectTheClass(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode
	currentUser = &User{Username: "bob", Privilege: PrivilegeViewer}

	var status int
	output := captureOutput(func() { status = runSingleCommand("configure") })
	if !strings.Contains(output, "permission denied") || currentMode != OperationalMode {
		t.Fatalf("ssh bob@router configure: status %d output %q", status, output)
	}
}
