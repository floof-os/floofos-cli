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
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/floof-os/floofos-cli/internal/config"
)

const (
	facilityUser = 1
	facilityAuth = 4

	severityError   = 3
	severityWarning = 4
	severityNotice  = 5
	severityInfo    = 6
)

var (
	syslogSocket     = "/dev/log"
	eventLogFile     = "/var/log/floofos/messages"
	syslogHostsFile  = "/etc/floofctl/syslog-hosts.json"
	remoteSyslogRule = "/etc/rsyslog.d/60-floofos-remote.conf"
	systemLogFile    = "/var/log/syslog"
	restartRsyslog   = func() error { return exec.Command("systemctl", "restart", "rsyslog").Run() }

	severityNames = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

	eventCategories = map[string][]string{
		"login":     {"LOGIN", "LOGIN_FAILED", "LOGIN_DENIED", "LOGOUT"},
		"commit":    {"COMMIT", "COMMIT_CONFIRMED", "COMMIT_CONFIRM_EXPIRED", "CONFIG_CHANGE", "ROLLBACK"},
		"interface": {"LINK_UP", "LINK_DOWN"},
		"routing":   {"BGP_STATE_CHANGED", "OSPF_NEIGHBOR_CHANGED", "BFD_SESSION_UP", "BFD_SESSION_DOWN"},
		"system":    {"SERVICE_FAILED", "SYSTEM_REBOOT", "AUDIT_ENABLED", "AUDIT_DISABLED"},
	}

	sshClient    string
	loginService string
	telnetHost   string
	sessionStart = time.Now()
	logoutOnce   sync.Once

	actionStatePattern = regexp.MustCompile(`action '([^']+)' (suspended|resumed)`)
)

func logEvent(facility, severity int, event, format string, args ...interface{}) {
	conn, err := net.Dial("unixgram", syslogSocket)
	if err != nil {
		return
	}
	defer conn.Close()

	message := event + ": " + fmt.Sprintf(format, args...)
	fmt.Fprintf(conn, "<%d>%s floofos[%d]: %s", facility*8+severity, time.Now().Format(time.Stamp), os.Getpid(), message)
}

func sessionLabel() string {
	tty := loginTTY()
	suffix := ""
	if tty != "" {
		suffix = " (" + tty + ")"
	}

	if loginService == "telnet" {
		if telnetHost != "" {
			return "from " + telnetHost + " via telnet" + suffix
		}
		return "via telnet" + suffix
	}
	if fields := strings.Fields(sshClient); len(fields) >= 2 && loginService != "console" {
		return fmt.Sprintf("from %s port %s via ssh", fields[0], fields[1]) + suffix
	}
	return "on console" + suffix
}

func sessionDuration(elapsed time.Duration) string {
	seconds := int(elapsed.Seconds())
	clock := fmt.Sprintf("%02d:%02d:%02d", seconds/3600%24, seconds/60%60, seconds%60)
	if days := seconds / 86400; days > 0 {
		return fmt.Sprintf("%dd %s", days, clock)
	}
	return clock
}

func eventUser() string {
	if currentUser != nil {
		return currentUser.Username
	}
	return "unknown"
}

func logLogin() {
	logEvent(facilityAuth, severityNotice, "LOGIN", "user %s logged in %s", eventUser(), sessionLabel())
}

func logLogout(reason string) {
	logoutOnce.Do(func() {
		logEvent(facilityAuth, severityNotice, "LOGOUT", "user %s %s %s, session %s", eventUser(), reason, sessionLabel(), sessionDuration(time.Since(sessionStart)))
	})
}

func redactSecrets(statement string) string {
	tokens := config.Tokenize(statement)
	snmpCommunity := len(tokens) >= 4 && tokens[0] == "set" && tokens[1] == "service" && tokens[2] == "snmp" && tokens[3] == "community"
	for index := 0; index+1 < len(tokens); index++ {
		switch tokens[index] {
		case "password", "secret", "private-key", "preshared-key", "crypto-key", "integ-key":
			tokens[index+1] = `"****"`
		case "community":
			if snmpCommunity {
				tokens[index+1] = `"****"`
			}
		case "shared-key-mic":
			if index+2 < len(tokens) && (tokens[index+1] == "string" || tokens[index+1] == "hex") {
				tokens[index+2] = `"****"`
			}
		}
	}
	return strings.Join(tokens, " ")
}

func logCommit(changes []config.Change, comment string, confirmMinutes int) {
	user := eventUser()
	for _, change := range changes {
		statement := change.New
		if change.Kind == config.ChangeRemoved {
			statement = config.DeleteForm(change.Old)
		}
		logEvent(facilityUser, severityInfo, "CONFIG_CHANGE", "user %s: %s", user, redactSecrets(statement))
	}

	message := fmt.Sprintf("user %s committed %d %s", user, len(changes), plural(len(changes), "change", "changes"))
	if comment != "" {
		message += fmt.Sprintf(", comment %q", comment)
	}
	if confirmMinutes > 0 {
		message += fmt.Sprintf(", confirmation required within %d %s", confirmMinutes, plural(confirmMinutes, "minute", "minutes"))
	}
	logEvent(facilityUser, severityNotice, "COMMIT", "%s", message)
}

func plural(count int, one, many string) string {
	if count == 1 {
		return one
	}
	return many
}

type eventEntry struct {
	time     time.Time
	severity string
	event    string
	message  string
}

func parseEventLine(line string) (eventEntry, bool) {
	fields := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(fields) < 3 {
		return eventEntry{}, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, fields[0])
	if err != nil {
		return eventEntry{}, false
	}
	event, message, found := strings.Cut(fields[2], ": ")
	if !found || event == "" || strings.ToUpper(event) != event {
		return eventEntry{}, false
	}
	severity := fields[1]
	switch severity {
	case "emerg":
		severity = "emergency"
	case "crit":
		severity = "critical"
	case "err":
		severity = "error"
	}
	return eventEntry{time: stamp, severity: severity, event: event, message: message}, true
}

type eventFilter struct {
	events []string
	prefix string
	user   string
	day    string
	last   int
}

func (f eventFilter) matches(entry eventEntry) bool {
	if f.prefix != "" && !strings.HasPrefix(entry.event, f.prefix) {
		return false
	}
	if len(f.events) > 0 {
		found := false
		for _, event := range f.events {
			found = found || event == entry.event
		}
		if !found {
			return false
		}
	}
	if f.user != "" && !strings.Contains(" "+entry.message+" ", " user "+f.user+" ") && !strings.HasPrefix(entry.message, "user "+f.user+":") {
		return false
	}
	if f.day != "" && entry.time.In(systemZone()).Format("2006-01-02") != f.day {
		return false
	}
	return true
}

func parseEventFilter(args []string) (eventFilter, string) {
	filter := eventFilter{last: 50}
	for position := 0; position < len(args); position++ {
		word := args[position]
		switch {
		case eventCategories[word] != nil:
			filter.events = eventCategories[word]
		case word == "today":
			filter.day = systemNow().Format("2006-01-02")
		case word == "user" || word == "last":
			if position+1 >= len(args) {
				return filter, "syntax error: " + word + " needs a value"
			}
			position++
			if word == "user" {
				filter.user = args[position]
				continue
			}
			count, err := strconv.Atoi(args[position])
			if err != nil || count < 1 || count > 1000000 {
				return filter, fmt.Sprintf("error: invalid entry count '%s' (1-1000000)", args[position])
			}
			filter.last = count
		default:
			return filter, fmt.Sprintf("unknown input `%s?'", word)
		}
	}
	return filter, ""
}

func readEvents(filter eventFilter) []eventEntry {
	data, err := os.ReadFile(eventLogFile)
	if err != nil {
		return nil
	}

	var entries []eventEntry
	for _, line := range strings.Split(string(data), "\n") {
		if entry, ok := parseEventLine(line); ok && filter.matches(entry) {
			entries = append(entries, entry)
		}
	}
	if len(entries) > filter.last {
		entries = entries[len(entries)-filter.last:]
	}
	return entries
}

func eventTable(entries []eventEntry) string {
	rows := [][]string{{"Time", "Severity", "Event", "Message"}}
	for _, entry := range entries {
		rows = append(rows, []string{entry.time.In(systemZone()).Format("2006-01-02 15:04:05"), entry.severity, entry.event, entry.message})
	}
	return formatColumns(rows)
}

func showEvents(filter eventFilter) {
	entries := readEvents(filter)
	if len(entries) == 0 {
		fmt.Println("No matching log entries")
		return
	}
	printWithPager(eventTable(entries))
}

func showSystemLogging(args []string) {
	if len(args) > 0 && args[0] == "audit" {
		showAuditLog(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "hosts" {
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}
		showSyslogHosts()
		return
	}

	filter, problem := parseEventFilter(args)
	if problem != "" {
		fmt.Println(problem)
		return
	}
	showEvents(filter)
}

type syslogHost struct {
	Address   string `json:"address"`
	Port      int    `json:"port,omitempty"`
	Transport string `json:"transport,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Source    string `json:"source-address,omitempty"`
}

func (h syslogHost) port() int {
	if h.Port == 0 {
		return 514
	}
	return h.Port
}

func (h syslogHost) transport() string {
	if h.Transport == "" {
		return "udp"
	}
	return h.Transport
}

func (h syslogHost) severity() string {
	if h.Severity == "" {
		return "info"
	}
	return h.Severity
}

func (h syslogHost) actionName() string {
	return "remote_" + strings.NewReplacer(".", "_", ":", "_").Replace(h.Address)
}

func loadSyslogHosts() []syslogHost {
	data, err := os.ReadFile(syslogHostsFile)
	if err != nil {
		return nil
	}
	var stored struct {
		Hosts []syslogHost `json:"hosts"`
	}
	if json.Unmarshal(data, &stored) != nil {
		return nil
	}
	return stored.Hosts
}

func saveSyslogHosts(hosts []syslogHost) error {
	if len(hosts) == 0 {
		if err := os.Remove(syslogHostsFile); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(struct {
		Hosts []syslogHost `json:"hosts"`
	}{hosts}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(syslogHostsFile), 0755); err != nil {
		return err
	}
	return os.WriteFile(syslogHostsFile, append(data, '\n'), 0644)
}

func severityLevel(name string) int {
	for level, known := range severityNames {
		if known == name {
			return level
		}
	}
	return -1
}

func setSystemLogging(args []string) bool {
	if len(args) == 2 && (args[0] == "audit" || args[0] == "routing") {
		switch args[1] {
		case "enable", "disable":
		default:
			return false
		}
		if args[0] == "audit" {
			setAuditLogging(args[1] == "enable")
		} else {
			setRoutingLogging(args[1] == "enable")
		}
		return true
	}

	if len(args) < 2 || args[0] != "host" {
		return false
	}

	address, err := netip.ParseAddr(args[1])
	if err != nil || address.Zone() != "" {
		fmt.Printf("error: invalid syslog host '%s' (expected an IPv4 or IPv6 address)\n", args[1])
		return true
	}

	hosts := loadSyslogHosts()
	position := -1
	for index, host := range hosts {
		if host.Address == address.String() {
			position = index
		}
	}
	if position < 0 {
		hosts = append(hosts, syslogHost{Address: address.String()})
		position = len(hosts) - 1
	}
	host := &hosts[position]

	switch {
	case len(args) == 2:
	case len(args) == 4 && args[2] == "port":
		port, err := strconv.Atoi(args[3])
		if err != nil || port < 1 || port > 65535 {
			fmt.Printf("error: invalid port '%s' (1-65535)\n", args[3])
			return true
		}
		host.Port = port
	case len(args) == 4 && args[2] == "transport":
		if args[3] != "udp" && args[3] != "tcp" {
			fmt.Printf("error: invalid transport '%s' (udp or tcp)\n", args[3])
			return true
		}
		host.Transport = args[3]
	case len(args) == 4 && args[2] == "severity":
		if severityLevel(args[3]) < 0 {
			fmt.Printf("error: invalid severity '%s' (%s)\n", args[3], strings.Join(severityNames, ", "))
			return true
		}
		host.Severity = args[3]
	case len(args) == 4 && args[2] == "source-address":
		source, err := netip.ParseAddr(args[3])
		if err != nil || source.Zone() != "" {
			fmt.Printf("error: invalid source-address '%s'\n", args[3])
			return true
		}
		host.Source = source.String()
	default:
		return false
	}

	if err := saveSyslogHosts(hosts); err != nil {
		fmt.Printf("error: could not save the syslog hosts: %v\n", err)
	}
	return true
}

func deleteSystemLogging(args []string) bool {
	switch {
	case len(args) == 0:
		setAuditLogging(true)
		setRoutingLogging(true)
		if err := saveSyslogHosts(nil); err != nil {
			fmt.Printf("error: could not save the syslog hosts: %v\n", err)
		}
		return true
	case len(args) == 1 && args[0] == "audit":
		setAuditLogging(true)
		return true
	case len(args) == 1 && args[0] == "routing":
		setRoutingLogging(true)
		return true
	case len(args) < 2 || len(args) > 3 || args[0] != "host":
		return false
	}

	hosts := loadSyslogHosts()
	var kept []syslogHost
	for _, host := range hosts {
		if host.Address != args[1] {
			kept = append(kept, host)
			continue
		}
		if len(args) == 2 {
			continue
		}
		switch args[2] {
		case "port":
			host.Port = 0
		case "transport":
			host.Transport = ""
		case "severity":
			host.Severity = ""
		case "source-address":
			host.Source = ""
		default:
			return false
		}
		kept = append(kept, host)
	}

	if err := saveSyslogHosts(kept); err != nil {
		fmt.Printf("error: could not save the syslog hosts: %v\n", err)
	}
	return true
}

func setAuditLogging(enabled bool) {
	if enabled == isLoggingSystemEnabled() {
		return
	}
	if !enabled {
		logEvent(facilityUser, severityWarning, "AUDIT_DISABLED", "user %s disabled the CLI audit log", eventUser())
		auditLogInfo("CLI audit log disabled")
	}
	if err := setLogConfig("LOGGING_SYSTEM_ENABLED", enabled); err != nil {
		fmt.Printf("error: could not update %s: %v\n", logConfFile, err)
		return
	}
	if enabled {
		logEvent(facilityUser, severityNotice, "AUDIT_ENABLED", "user %s enabled the CLI audit log", eventUser())
		auditLogInfo("CLI audit log enabled")
	}
}

func setRoutingLogging(enabled bool) {
	if err := setLogConfig("LOGGING_BGP_ENABLED", enabled); err != nil {
		fmt.Printf("error: could not update %s: %v\n", logConfFile, err)
	}
}

func remoteSyslogConfig(hosts []syslogHost) string {
	var out strings.Builder
	for _, host := range hosts {
		parameters := []string{
			`type="omfwd"`,
			fmt.Sprintf(`name="%s"`, host.actionName()),
			fmt.Sprintf(`target="%s"`, host.Address),
			fmt.Sprintf(`port="%d"`, host.port()),
			fmt.Sprintf(`protocol="%s"`, host.transport()),
		}
		if host.Source != "" {
			parameters = append(parameters, fmt.Sprintf(`address="%s"`, host.Source))
		}
		parameters = append(parameters, `queue.type="LinkedList"`, `queue.size="10000"`, `action.resumeRetryCount="-1"`, `action.resumeInterval="30"`)
		out.WriteString(fmt.Sprintf("if $syslogseverity <= %d then {\n", severityLevel(host.severity())))
		out.WriteString("    action(" + strings.Join(parameters, " ") + ")\n")
		out.WriteString("}\n")
	}
	return out.String()
}

func writeIfChanged(path, content string) (bool, error) {
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(current, []byte(content)) {
		return false, nil
	}
	if content == "" {
		if os.IsNotExist(err) {
			return false, nil
		}
		return true, os.Remove(path)
	}
	if _, statErr := os.Stat(filepath.Dir(path)); statErr != nil {
		return false, nil
	}
	return true, os.WriteFile(path, []byte(content), 0644)
}

func syncLogging() {
	routingRule := ""
	if !isLoggingBGPEnabled() {
		routingRule = ":programname, startswith, \"bird\" stop\n"
	}

	changed := false
	for _, file := range []struct{ path, content string }{
		{bgpSyslogRule, routingRule},
		{remoteSyslogRule, remoteSyslogConfig(loadSyslogHosts())},
	} {
		updated, err := writeIfChanged(file.path, file.content)
		if err != nil {
			fmt.Printf("warning: could not write %s: %v\n", file.path, err)
		}
		changed = changed || updated
	}

	if changed {
		if err := restartRsyslog(); err != nil {
			fmt.Println("warning: rsyslog did not restart, the logging change applies after its next restart")
		}
	}
}

func loggingConfigLines(all bool) []string {
	var lines []string
	audit, routing := isLoggingSystemEnabled(), isLoggingBGPEnabled()
	if all || !audit {
		lines = append(lines, "set system logging audit "+onOffWord(audit))
	}
	if all || !routing {
		lines = append(lines, "set system logging routing "+onOffWord(routing))
	}
	for _, host := range loadSyslogHosts() {
		prefix := "set system logging host " + host.Address
		lines = append(lines, prefix)
		if all || host.Port != 0 {
			lines = append(lines, fmt.Sprintf("%s port %d", prefix, host.port()))
		}
		if all || host.Transport != "" {
			lines = append(lines, prefix+" transport "+host.transport())
		}
		if all || host.Severity != "" {
			lines = append(lines, prefix+" severity "+host.severity())
		}
		if host.Source != "" {
			lines = append(lines, prefix+" source-address "+host.Source)
		}
	}
	return lines
}

func onOffWord(enabled bool) string {
	if enabled {
		return "enable"
	}
	return "disable"
}

func syslogHostStates() map[string]string {
	states := map[string]string{}
	data, err := os.ReadFile(systemLogFile)
	if err != nil {
		return states
	}
	if len(data) > 1<<20 {
		data = data[len(data)-1<<20:]
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "rsyslogd") {
			continue
		}
		match := actionStatePattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		state := "forwarding"
		if match[2] == "suspended" {
			state = "suspended"
			if stamp, err := time.Parse(time.RFC3339Nano, strings.Fields(line)[0]); err == nil {
				state += " since " + stamp.In(systemZone()).Format("2006-01-02 15:04:05")
			}
		}
		states[match[1]] = state
	}
	return states
}

func showSyslogHosts() {
	hosts := loadSyslogHosts()
	if len(hosts) == 0 {
		fmt.Println("No remote syslog hosts configured")
		return
	}

	running := isServiceActive("rsyslog")
	states := syslogHostStates()
	rows := [][]string{{"Host", "Port", "Transport", "Severity", "Source", "Status"}}
	for _, host := range hosts {
		status := "forwarding"
		switch {
		case !running:
			status = "rsyslog is not running"
		case states[host.actionName()] != "":
			status = states[host.actionName()]
		}
		rows = append(rows, []string{host.Address, strconv.Itoa(host.port()), host.transport(), host.severity(), valueOrDash(host.Source), status})
	}
	fmt.Print(formatColumns(rows))
}

func showLogViewHelp(args []string) {
	switch {
	case len(args) > 0 && args[0] == "audit":
		showAuditHelp(args[1:])
		return
	case len(args) > 0 && args[0] == "hosts":
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}
		helpRow("<cr>", "Execute command")
		return
	}

	for position := 0; position < len(args); position++ {
		word := args[position]
		switch {
		case eventCategories[word] != nil, word == "today":
		case word == "user" || word == "last":
			if position+1 == len(args) {
				if word == "last" {
					helpRow("<1-1000000>", "Number of events")
				} else {
					helpRow("<username>", "User to filter on")
				}
				return
			}
			position++
		default:
			fmt.Printf("unknown input `%s?'\n", word)
			return
		}
	}

	if len(args) == 0 {
		helpRow("<cr>", "The last 50 events")
		helpRow("audit", "CLI audit log, every command typed in the CLI")
	} else {
		helpRow("<cr>", "Execute command")
	}
	helpRow("commit", "Commits, rollbacks and configuration changes")
	if len(args) == 0 {
		helpRow("hosts", "Remote syslog hosts and their status")
	}
	helpRow("interface", "Interface up and down events")
	helpRow("last", "The last N events")
	helpRow("login", "Logins, failed and refused logins, and logouts")
	helpRow("routing", "BGP, OSPF and BFD events")
	helpRow("system", "Service failures, reboots and audit log changes")
	helpRow("today", "Events of today")
	helpRow("user", "Events of one user")
}

func showAuditHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("<cr>", "The last 50 entries")
		helpRow("commit", "Commit entries only")
		helpRow("config", "Configuration entries only")
		helpRow("last", "The last N entries")
		helpRow("today", "Entries recorded today")
		helpRow("user", "Entries of one user")
	case (args[0] == "commit" || args[0] == "config" || args[0] == "today") && len(args) == 1:
		helpRow("<cr>", "Execute command")
	case args[0] == "last" && len(args) == 1:
		helpRow("<1-1000000>", "Number of entries")
	case args[0] == "user" && len(args) == 1:
		names := listAuditLogUsernames()
		if len(names) == 0 {
			helpRow("<username>", "User to filter on")
		}
		for _, name := range names {
			helpRow(name, "Entries recorded for this user")
		}
	case (args[0] == "last" || args[0] == "user") && len(args) == 2:
		helpRow("<cr>", "Execute command")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}
