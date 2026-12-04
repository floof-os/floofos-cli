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
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/floof-os/floofos-cli/internal/config"
)

func useTestLoggingFiles(t *testing.T) string {
	t.Helper()
	scratch := t.TempDir()

	previous := []string{logConfFile, bgpSyslogRule, syslogHostsFile, remoteSyslogRule, eventLogFile, systemLogFile, timezoneFile, syslogSocket}
	previousRestart := restartRsyslog
	t.Cleanup(func() {
		logConfFile, bgpSyslogRule, syslogHostsFile, remoteSyslogRule = previous[0], previous[1], previous[2], previous[3]
		eventLogFile, systemLogFile, timezoneFile, syslogSocket = previous[4], previous[5], previous[6], previous[7]
		restartRsyslog = previousRestart
	})

	os.MkdirAll(filepath.Join(scratch, "rsyslog.d"), 0755)
	logConfFile = filepath.Join(scratch, "log.conf")
	bgpSyslogRule = filepath.Join(scratch, "rsyslog.d", "49-floofos-bgp.conf")
	syslogHostsFile = filepath.Join(scratch, "syslog-hosts.json")
	remoteSyslogRule = filepath.Join(scratch, "rsyslog.d", "60-floofos-remote.conf")
	eventLogFile = filepath.Join(scratch, "messages")
	systemLogFile = filepath.Join(scratch, "syslog")
	timezoneFile = filepath.Join(scratch, "timezone")
	syslogSocket = filepath.Join(scratch, "missing.sock")
	os.WriteFile(timezoneFile, []byte("UTC\n"), 0644)
	restartRsyslog = func() error { return nil }
	return scratch
}

func listenForEvents(t *testing.T) func() []string {
	t.Helper()
	path := filepath.Join(os.TempDir(), fmt.Sprintf("floofos-%d.sock", time.Now().UnixNano()))
	listener, err := net.ListenPacket("unixgram", path)
	if err != nil {
		t.Skipf("unix datagram sockets unavailable: %v", err)
	}
	t.Cleanup(func() { listener.Close(); os.Remove(path) })
	syslogSocket = path

	return func() []string {
		var received []string
		buffer := make([]byte, 4096)
		for {
			listener.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			count, _, err := listener.ReadFrom(buffer)
			if err != nil {
				return received
			}
			received = append(received, string(buffer[:count]))
		}
	}
}

func TestEventsAreSentAsSyslogMessages(t *testing.T) {
	useTestLoggingFiles(t)
	received := listenForEvents(t)
	previous := sshClient
	t.Cleanup(func() { sshClient = previous })
	sshClient = "203.0.113.7 51234 22"

	logEvent(facilityAuth, severityNotice, "LOGIN", "user %s logged in %s", "root", "from 203.0.113.7 port 51234 via ssh")
	messages := received()
	if len(messages) != 1 {
		t.Fatalf("got %d messages: %q", len(messages), messages)
	}
	want := fmt.Sprintf(" floofos[%d]: LOGIN: user root logged in from 203.0.113.7 port 51234 via ssh", os.Getpid())
	if !strings.HasPrefix(messages[0], "<37>") || !strings.HasSuffix(messages[0], want) {
		t.Fatalf("message %q, want <37> ... %q", messages[0], want)
	}
	if label := sessionLabel(); !strings.HasPrefix(label, "from 203.0.113.7 port 51234 via ssh") {
		t.Fatalf("session label %q", label)
	}
}

func TestCommitEventsListEveryChangeWithoutSecrets(t *testing.T) {
	useTestLoggingFiles(t)
	received := listenForEvents(t)
	newTestSession(t, nil)

	logCommit([]config.Change{
		{Kind: config.ChangeAdded, New: `set protocols bgp peer UP1 session password "s3cret"`},
		{Kind: config.ChangeRemoved, Old: "set system ntp server 192.0.2.123"},
		{Kind: config.ChangeAdded, New: "set service snmp community private"},
	}, "add upstream", 5)

	var events []string
	for _, message := range received() {
		events = append(events, message[strings.Index(message, "]: ")+3:])
	}
	want := []string{
		`CONFIG_CHANGE: user ` + eventUser() + `: set protocols bgp peer UP1 session password "****"`,
		`CONFIG_CHANGE: user ` + eventUser() + `: delete system ntp server 192.0.2.123`,
		`CONFIG_CHANGE: user ` + eventUser() + `: set service snmp community "****"`,
		`COMMIT: user ` + eventUser() + ` committed 3 changes, comment "add upstream", confirmation required within 5 minutes`,
	}
	if strings.Join(events, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events\n--- got\n%s\n--- want\n%s", strings.Join(events, "\n"), strings.Join(want, "\n"))
	}
}

func TestEventViewFiltersByCategoryUserAndCount(t *testing.T) {
	useTestLoggingFiles(t)
	os.WriteFile(eventLogFile, []byte(strings.Join([]string{
		"2026-11-27T19:40:00.000001+00:00 notice LOGIN: user root logged in from 203.0.113.7 port 51234 via ssh (pts/0)",
		"2026-11-27T19:41:00.000001+00:00 warning LINK_DOWN: interface ge-1-0 changed state to down",
		"2026-11-27T19:42:00.000001+00:00 warning LOGIN_FAILED: user admin from 198.51.100.9 port 40112 via ssh, reason invalid user",
		"2026-11-27T19:43:00.000001+00:00 info CONFIG_CHANGE: user root: set system ntp server 192.0.2.123",
		"2026-11-27T19:43:00.000002+00:00 notice COMMIT: user root committed 1 change",
		"not an event line",
	}, "\n")+"\n"), 0644)

	filter, problem := parseEventFilter([]string{"login"})
	if problem != "" {
		t.Fatal(problem)
	}
	want := `Time                 Severity  Event         Message
2026-11-27 19:40:00  notice    LOGIN         user root logged in from 203.0.113.7 port 51234 via ssh (pts/0)
2026-11-27 19:42:00  warning   LOGIN_FAILED  user admin from 198.51.100.9 port 40112 via ssh, reason invalid user
`
	if got := eventTable(readEvents(filter)); got != want {
		t.Fatalf("login events\n--- got\n%s--- want\n%s", got, want)
	}

	filter, _ = parseEventFilter([]string{"user", "root", "last", "2"})
	entries := readEvents(filter)
	if len(entries) != 2 || entries[0].event != "CONFIG_CHANGE" || entries[1].event != "COMMIT" {
		t.Fatalf("user root last 2 = %+v", entries)
	}

	for _, args := range [][]string{{"last", "0"}, {"user"}, {"bogus"}} {
		if _, problem := parseEventFilter(args); problem == "" {
			t.Errorf("%v: expected a problem", args)
		}
	}
}

func TestRemoteSyslogHostsRenderAndReset(t *testing.T) {
	useTestLoggingFiles(t)

	for _, args := range [][]string{
		{"host", "192.0.2.10"},
		{"host", "2001:db8::9", "port", "6514"},
		{"host", "2001:db8::9", "transport", "tcp"},
		{"host", "2001:db8::9", "severity", "warning"},
		{"host", "192.0.2.10", "source-address", "198.51.100.1"},
		{"routing", "disable"},
	} {
		if !setSystemLogging(args) {
			t.Fatalf("set system logging %v was not handled", args)
		}
	}

	want := []string{
		"set system logging routing disable",
		"set system logging host 192.0.2.10",
		"set system logging host 192.0.2.10 source-address 198.51.100.1",
		"set system logging host 2001:db8::9",
		"set system logging host 2001:db8::9 port 6514",
		"set system logging host 2001:db8::9 transport tcp",
		"set system logging host 2001:db8::9 severity warning",
	}
	if got := loggingConfigLines(false); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("running config\n--- got\n%s\n--- want\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	rsyslog := remoteSyslogConfig(loadSyslogHosts())
	for _, line := range []string{
		`if $syslogseverity <= 6 then {`,
		`    action(type="omfwd" name="remote_192_0_2_10" target="192.0.2.10" port="514" protocol="udp" address="198.51.100.1" queue.type="LinkedList" queue.size="10000" action.resumeRetryCount="-1" action.resumeInterval="30")`,
		`if $syslogseverity <= 4 then {`,
		`    action(type="omfwd" name="remote_2001_db8__9" target="2001:db8::9" port="6514" protocol="tcp" queue.type="LinkedList" queue.size="10000" action.resumeRetryCount="-1" action.resumeInterval="30")`,
	} {
		if !strings.Contains(rsyslog, line+"\n") {
			t.Errorf("rsyslog config lacks %q:\n%s", line, rsyslog)
		}
	}

	deleteSystemLogging([]string{"host", "2001:db8::9", "port"})
	deleteSystemLogging([]string{"host", "192.0.2.10"})
	hosts := loadSyslogHosts()
	if len(hosts) != 1 || hosts[0].Address != "2001:db8::9" || hosts[0].Port != 0 || hosts[0].Transport != "tcp" {
		t.Fatalf("hosts after delete = %+v", hosts)
	}

	deleteSystemLogging(nil)
	if loadSyslogHosts() != nil || !isLoggingBGPEnabled() || !isLoggingSystemEnabled() {
		t.Fatalf("delete system logging did not reset everything: hosts %+v", loadSyslogHosts())
	}

	for _, args := range [][]string{{"host", "fe80::1%ge-1-0"}, {"host", "192.0.2.10", "port", "0"}, {"host", "192.0.2.10", "severity", "loud"}} {
		output := captureOutput(func() { setSystemLogging(args) })
		if !strings.HasPrefix(output, "error: ") {
			t.Errorf("%v: output %q, want an error", args, output)
		}
	}
}

func TestSyncLoggingRestartsRsyslogOnlyWhenTheConfigChanges(t *testing.T) {
	useTestLoggingFiles(t)
	restarts := 0
	restartRsyslog = func() error { restarts++; return nil }

	syncLogging()
	if restarts != 0 {
		t.Fatalf("default logging restarted rsyslog %d times", restarts)
	}

	setSystemLogging([]string{"routing", "disable"})
	setSystemLogging([]string{"host", "192.0.2.10"})
	syncLogging()
	syncLogging()
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}
	if rule, _ := os.ReadFile(bgpSyslogRule); string(rule) != ":programname, startswith, \"bird\" stop\n" {
		t.Fatalf("routing rule = %q", rule)
	}

	deleteSystemLogging(nil)
	syncLogging()
	for _, path := range []string{bgpSyslogRule, remoteSyslogRule} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s still exists after delete system logging", path)
		}
	}
	if restarts != 2 {
		t.Fatalf("restarts = %d, want 2", restarts)
	}
}

func TestSyslogHostStatusFollowsRsyslogMessages(t *testing.T) {
	useTestLoggingFiles(t)
	os.WriteFile(systemLogFile, []byte(strings.Join([]string{
		"2026-11-27T19:40:01.000000+00:00 floofos rsyslogd: action 'remote_192_0_2_10' suspended (module 'builtin:omfwd'), retry 0.",
		"2026-11-27T19:40:01.000000+00:00 floofos rsyslogd: action 'remote_2001_db8__9' suspended (module 'builtin:omfwd'), retry 0.",
		"2026-11-27T19:45:00.000000+00:00 floofos rsyslogd: action 'remote_2001_db8__9' resumed (module 'builtin:omfwd')",
	}, "\n")), 0644)

	states := syslogHostStates()
	if states["remote_192_0_2_10"] != "suspended since 2026-11-27 19:40:01" || states["remote_2001_db8__9"] != "forwarding" {
		t.Fatalf("states = %v", states)
	}
}

func TestConfigurationStatementsAreAuditedAsConfig(t *testing.T) {
	newTestSession(t, nil)
	previous := auditLog
	t.Cleanup(func() { auditLog = previous })
	auditLog = filepath.Join(t.TempDir(), "audit.log")

	auditLogInput(`set system login user ops1 password "Rahasia123"`)
	auditLogInput("delete system ntp server 192.0.2.10")
	auditLogInput("show version")
	currentMode = OperationalMode
	auditLogInput("show compare")

	data, _ := os.ReadFile(auditLog)
	log := string(data)
	for _, want := range []string{"[CONFIG] irsyad: set system login user ops1 password \"****\"", "[CONFIG] irsyad: delete system ntp server 192.0.2.10", "[CMD] irsyad: show version", "[CMD] irsyad: show compare"} {
		if !strings.Contains(log, want) {
			t.Errorf("audit log is missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "Rahasia123") {
		t.Fatalf("the audit log must not hold a clear text password:\n%s", log)
	}
}

func TestRefusedLoginsAreLoginEvents(t *testing.T) {
	found := false
	for _, event := range eventCategories["login"] {
		found = found || event == "LOGIN_DENIED"
	}
	if !found {
		t.Fatal("show system logging login must list logins refused by the service check")
	}
}
