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
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/readline"
	"github.com/floof-os/floofos-cli/internal/routing"
	"github.com/floof-os/floofos-cli/internal/security"
	"github.com/floof-os/floofos-cli/internal/snmp"
	"github.com/floof-os/floofos-cli/internal/system"
	"github.com/peterh/liner"
	"golang.org/x/term"
)

const useInstantHelp = true

type Mode int

const (
	OperationalMode Mode = iota
	ConfigurationMode
)

type UserPrivilege int

const (
	PrivilegeViewer   UserPrivilege = 5
	PrivilegeOperator UserPrivilege = 10
	PrivilegeAdmin    UserPrivilege = 15
)

type User struct {
	Username  string        `json:"username"`
	Privilege UserPrivilege `json:"privilege"`
	Created   string        `json:"created"`
	Services  []string      `json:"services"`
}

type UserDatabase struct {
	Users []User `json:"users"`
}

var (
	usersFile  = "/etc/floofctl/users.json"
	shadowFile = "/etc/shadow"
)

var logoutReason = "logged out"

var (
	auditLog        = "/var/log/floofctl/audit.log"
	logConfFile     = "/etc/floofctl/log.conf"
	bgpSyslogRule   = "/etc/rsyslog.d/49-floofos-bgp.conf"
	wireguardKeyDir = "/etc/floofos-config/wireguard"
)

var completionTree = map[string][]string{
	"_root_op": {
		"clear",
		"configure",
		"show",
		"ping",
		"traceroute",
		"system",
		"start",
		"exit",
		"quit",
	},
	"start": {
		"shell",
	},
	"_root_config": {
		"backup",
		"commit",
		"create",
		"delete",
		"ip",
		"mpls",
		"ping",
		"rollback",
		"set",
		"show",
		"sr",
		"system",
		"trace",
		"traceroute",
		"exit", "end", "quit",
		"clear",
		"enable",
		"disable",
		"test",
		"lcp",
		"debug",
		"dump",
	},
	"commit": {
		"check",
		"comment",
		"confirmed",
	},
	"show running-config": {
		"all",
		"firewall",
		"protocols",
		"routing-options",
	},
	"show firewall": {
		"control-plane",
		"filter",
		"interface",
		"log",
	},
	"show firewall log": {
		"last",
	},
	"show running-config protocols": {
		"bfd",
		"bgp",
		"ospf",
		"ospfv3",
	},
	"show ospf": {
		"interface",
		"lsadb",
		"neighbors",
		"route",
		"state",
		"topology",
	},
	"show ospfv3": {
		"interface",
		"lsadb",
		"neighbors",
		"route",
		"state",
		"topology",
	},
	"show bfd": {
		"sessions",
	},
	"show chassis": {
		"environment",
		"hardware",
	},
	"show": {
		"backups",
		"bfd",
		"bgp",
		"chassis",
		"compare",
		"ospf",
		"ospfv3",
		"protocols",
		"resource",
		"running-config",
		"service",
		"system",
		"traffic",
		"users",
		"firewall",
		"version",
		"hardware-interfaces",
		"runtime",
		"buffers",
		"memory",
		"threads",
		"api",
		"errors",
		"interface",
		"ip",
		"ip6",
		"bond",
		"bridge", "bridge-domain",
		"vxlan",
		"gre",
		"tap",
		"vhost", "vhost-user",
		"memif",
		"dpdk",
		"pci",
		"cpu",
		"physmem",
		"heap",
		"pools",
		"stats",
		"counters",
		"histogram",
		"node",
		"graph",
		"trace",
		"punt",
		"feature",
		"workers",
		"clock",
		"time",
		"logging",
		"nat",
		"acl",
		"classify",
		"arp",
		"fib",
		"adjacency",
		"bfd",
		"ipsec",
		"ikev2",
		"wireguard",
		"segment-routing",
		"mpls",
		"policer",
		"qos",
		"flow",
		"flowprobe",
		"perfmon",
		"plugins",
		"l2fib",
		"l2fwd",
		"protocols",
		"route",
		"static",
		"kernel",
		"babel",
		"rpki",
		"status",
		"symbols",
		"tables",
		"filter",
		"functions",
	},
	"show interface": {
		"addr",
		"rx-placement",
	},
	"show hardware-interfaces": {},
	"show runtime":             {},
	"show buffers":             {},
	"show node":                {},
	"show dpdk": {
		"buffer",
		"version",
		"physmem",
	},
	"show ip": {
		"fib",
		"mfib",
		"neighbor",
		"neighbors",
	},
	"show ip fib":       {},
	"show ip mfib":      {},
	"show ip neighbor":  {},
	"show ip neighbors": {},
	"show ip6": {
		"fib",
		"mfib",
		"neighbor",
		"neighbors",
	},
	"show ip6 fib":       {},
	"show ip6 mfib":      {},
	"show ip6 neighbor":  {},
	"show ip6 neighbors": {},
	"ip": {
		"route",
	},
	"ip route": {
		"add",
		"del",
	},
	"ip route add": {
		"<dst-ip-addr>/<width>",
	},
	"ip route del": {
		"<dst-ip-addr>/<width>",
	},
	"mpls": {
		"table",
		"local-label",
		"tunnel",
	},
	"mpls table": {
		"add",
		"del",
	},
	"mpls table add": {
		"<table-id>",
	},
	"mpls table del": {
		"<table-id>",
	},
	"mpls local-label": {
		"add",
		"del",
	},
	"mpls local-label add": {
		"<label>",
	},
	"mpls local-label del": {
		"<label>",
	},
	"mpls tunnel": {
		"multicast",
		"l2-only",
		"via",
	},
	"sr": {
		"mpls",
		"localsid",
		"policy",
		"steer",
		"pt",
	},
	"sr localsid": {
		"del",
		"address",
	},
	"sr localsid del": {
		"address",
	},
	"sr localsid address": {
		"<ipv6-address>",
	},
	"sr policy": {
		"add",
		"del",
		"mod",
	},
	"sr policy add": {
		"bsid",
	},
	"sr policy del": {
		"bsid",
		"index",
	},
	"sr policy mod": {
		"bsid",
		"index",
	},
	"sr steer": {
		"del",
		"l3",
		"l2",
	},
	"sr steer l3": {
		"<prefix>",
	},
	"sr steer l2": {
		"<interface>",
	},
	"sr steer del": {
		"l3",
		"l2",
	},
	"sr pt": {
		"add",
		"del",
	},
	"sr pt add": {
		"iface",
	},
	"sr pt del": {
		"iface",
	},
	"sr mpls": {
		"policy",
		"steer",
	},
	"sr mpls policy": {
		"add",
		"del",
		"mod",
		"te",
	},
	"sr mpls policy add": {
		"bsid",
	},
	"sr mpls policy del": {
		"bsid",
	},
	"sr mpls policy mod": {
		"bsid",
	},
	"sr mpls policy te": {
		"bsid",
	},
	"sr mpls steer": {
		"del",
		"l3",
	},
	"sr mpls steer l3": {
		"<prefix>",
	},
	"sr mpls steer del": {
		"l3",
	},
	"wireguard": {
		"create",
		"delete",
		"peer",
	},
	"wireguard create": {
		"listen-port",
	},
	"wireguard delete": {
		"<interface>",
	},
	"wireguard peer": {
		"add",
		"remove",
	},
	"wireguard peer add": {
		"<wg-interface>",
	},
	"wireguard peer remove": {
		"<peer-index>",
	},
	"show nat": {
		"sessions",
		"users",
		"interfaces",
		"static",
		"pools",
	},
	"show acl": {
		"index",
		"lookup",
		"applied",
	},
	"show lcp":           {},
	"show bond":          {},
	"show bridge-domain": {},
	"show ipsec": {
		"sa",
		"spd",
		"tunnel",
		"all",
		"backends",
		"interface",
		"protect",
	},
	"show mpls": {
		"fib",
		"interface",
	},
	"show wireguard": {
		"interface",
		"peer",
		"mode",
		"keypairs",
		"keypair",
	},
	"show wireguard keypair": {
		"<name>",
	},
	"show vxlan": {
		"tunnel",
	},
	"show protocols":     {"all"},
	"show protocols all": {},
	"show route": {
		"all", "community", "count", "export", "filter", "filtered", "for", "in", "import",
		"noexport", "origin-as", "preexport", "primary", "protocol", "rpki", "stats",
		"table", "transit-as", "where",
	},
	"show route origin-as":    {},
	"show route transit-as":   {},
	"show route community":    {},
	"show route rpki":         {"valid", "invalid", "unknown"},
	"show route for":          {"all"},
	"show route in":           {"all"},
	"show route table":        {"all"},
	"show route filter":       {"all"},
	"show route where":        {"all"},
	"show route export":       {"table", "all"},
	"show route import":       {"table", "all"},
	"show route preexport":    {"all"},
	"show route noexport":     {"all"},
	"show route protocol":     {"all"},
	"show route export table": {},
	"show route import table": {},
	"show symbols":            {},
	"system": {
		"install",
		"reboot",
	},
	"set system ntp": {
		"server",
	},
	"show system": {
		"time",
		"logging",
		"commit",
	},
	"show system logging": {
		"audit",
		"commit",
		"hosts",
		"interface",
		"last",
		"login",
		"routing",
		"system",
		"today",
		"user",
	},
	"show system logging audit": {
		"commit",
		"config",
		"last",
		"today",
		"user",
	},
	"show system logging last": {},
	"show system logging user": {},
	"show bgp": {
		"bmp",
		"logging",
		"neighbor",
		"peer",
		"summary",
	},
	"show bgp logging": {
		"last",
	},
	"show bgp logging last": {},
	"show bgp peer": {
		"<peer-name>",
	},
	"show bgp neighbor": {
		"<ip-address>",
	},
	"show traffic": {
		"interface",
	},
	"show service": {
		"ssh",
		"snmp",
		"telnet",
	},
	"show service snmp": {
		"statistics",
	},
	"set": {
		"firewall",
		"hostname",
		"protocols",
		"routing-options",
		"system",
		"service",
		"interface",
		"ip",
		"ip6",
		"logging",
	},
	"set service": {
		"ssh",
		"snmp",
		"telnet",
	},
	"set service ssh": {
		"listen-address",
		"password-auth",
		"port",
		"rate-limit",
		"root-login",
	},
	"set service telnet": {
		"listen-address",
		"port",
		"rate-limit",
	},
	"set service ssh port": {
		"<1-65535>",
	},
	"set service ssh root-login": {
		"enable",
		"disable",
	},
	"set service ssh password-auth": {
		"enable",
		"disable",
	},
	"set service ssh listen-address": {
		"<ip-address>",
	},
	"set service snmp": {
		"community",
		"contact",
		"location",
	},
	"set service snmp community": {
		"<string>",
	},
	"set service snmp location": {
		"<string>",
	},
	"set service snmp contact": {
		"<string>",
	},
	"set interface": {
		"state",
		"ip",
		"ip6",
		"mac",
		"mtu",
		"promiscuous",
		"rx-mode",
		"rx-placement",
		"tx-queue",
		"up",
		"down",
	},
	"set interface state": {},
	"set interface ip": {
		"address",
		"table",
	},
	"set interface ip6": {
		"address",
		"table",
	},
	"set interface rx-mode": {
		"polling",
		"interrupt",
		"adaptive",
	},
	"set interface rx-placement": {
		"queue",
		"worker",
	},
	"set sr": {
		"encaps",
	},
	"set sr encaps": {
		"source",
		"hop-limit",
	},
	"set sr encaps source": {
		"addr",
	},
	"set sr encaps hop-limit": {
		"<value>",
	},
	"set ip": {
		"neighbor",
		"punt",
		"local",
		"table",
		"route",
		"adjacency",
	},
	"set ip6": {
		"neighbor",
		"punt",
		"local",
		"table",
		"route",
		"adjacency",
	},
	"set logging": {
		"level",
		"class",
		"unthrottle",
		"size",
	},
	"set logging level": {
		"emerg",
		"alert",
		"crit",
		"err",
		"warn",
		"notice",
		"info",
		"debug",
		"disabled",
	},
	"set system": {
		"clock",
		"logging",
		"login",
		"name-server",
		"ntp",
		"time-zone",
	},
	"set system login": {
		"protection",
		"user",
	},
	"set system login protection": {
		"ban-time",
		"disable",
		"enable",
		"find-time",
		"max-retry",
	},
	"set system login user": {},
	"set system time-zone":  {},
	"set system name-server": {
		"<ip-address>",
	},
	"set system logging": {
		"audit",
		"host",
		"routing",
	},
	"set system logging audit": {
		"enable",
		"disable",
	},
	"set system logging host": {
		"<ip-address>",
	},
	"set system logging routing": {
		"enable",
		"disable",
	},
	"create": {
		"loopback",
		"bridge-domain",
		"bond",
		"vxlan",
		"gre",
		"tap",
		"vhost",
		"vhost-user",
		"memif",
		"sub-interface",
		"wireguard",
	},
	"create wireguard": {
		"keypair",
	},
	"create wireguard keypair": {
		"name",
	},
	"create loopback":      {},
	"create bridge-domain": {},
	"create bond":          {},
	"create vxlan":         {},
	"create gre":           {},
	"create tap":           {},
	"create vhost-user":    {},
	"create memif":         {},
	"delete": {
		"firewall",
		"hostname",
		"system",
		"service",
		"loopback",
		"bond",
		"tap",
		"vhost-user",
		"memif",
		"sub-interface",
		"wireguard",
		"protocols",
		"routing-options",
	},
	"delete wireguard": {
		"keypair",
	},
	"delete wireguard keypair": {
		"<name>",
	},
	"delete loopback":   {},
	"delete bond":       {},
	"delete tap":        {},
	"delete vhost-user": {},
	"delete memif":      {},
	"delete hostname":   {},
	"delete system": {
		"logging",
		"login",
		"name-server",
		"ntp",
		"time-zone",
	},
	"delete system login": {
		"protection",
		"user",
	},
	"delete system login protection": {
		"ban-time",
		"find-time",
		"max-retry",
	},
	"delete system login user": {},
	"delete service": {
		"ssh",
		"snmp",
		"telnet",
	},
	"delete service ssh": {
		"listen-address",
		"password-auth",
		"port",
		"rate-limit",
		"root-login",
	},
	"delete service telnet": {
		"listen-address",
		"port",
		"rate-limit",
	},
	"delete service snmp": {
		"community",
		"location",
		"contact",
	},
	"clear": {
		"bgp",
		"counters",
		"errors",
		"hardware",
		"interface",
		"runtime",
		"trace",
		"nat",
		"session",
		"acl",
		"logging",
	},
	"clear bgp":      {"peer"},
	"clear bgp peer": {"<peer-name>"},
	"enable":         {},
	"disable":        {},
	"test": {
		"heap-validate",
		"papi",
		"adjacency",
		"bundle",
		"classify",
		"counter",
		"dhcp",
		"fib",
		"flow",
		"ip",
		"ip6",
		"l2",
		"lcp",
		"map",
		"mpcap",
		"node",
		"pg",
		"physmem",
		"punt",
		"session",
		"stats",
		"tcp",
		"udp",
		"vlib",
		"vpe",
	},
	"lcp": {
		"create",
		"delete",
	},
	"restart": {},
	"down":    {},
	"up":      {},
	"debug": {
		"protocols",
		"channels",
		"interfaces",
		"events",
		"packets",
		"filters",
		"states",
		"routes",
		"all",
		"off",
	},
	"debug protocols": {},
	"dump": {
		"protocols",
		"tables",
		"neighbors",
		"attributes",
		"routes",
		"filters",
		"interfaces",
	},
	"backup": {
		"export",
		"import",
	},
	"backup export": {
		"<name>",
		"path",
	},
	"backup import": {
		"<name>",
		"path",
	},
}

var currentMode = OperationalMode
var currentHostname = ""

const (
	defaultHostname = "floofos"
	defaultTimezone = "Etc/UTC"
)

var hostnameFile = "/etc/hostname"

var timezoneFile = "/etc/timezone"

var (
	cachedZoneName string
	cachedZone     *time.Location
)

func systemZone() *time.Location {
	data, err := os.ReadFile(timezoneFile)
	if err != nil {
		return time.Local
	}

	name := strings.TrimSpace(string(data))
	if name == "" {
		return time.Local
	}

	if name == cachedZoneName && cachedZone != nil {
		return cachedZone
	}

	zone, err := time.LoadLocation(name)
	if err != nil {
		return time.Local
	}

	cachedZoneName = name
	cachedZone = zone
	return zone
}

func systemNow() time.Time {
	return time.Now().In(systemZone())
}

var hasUnsavedChanges = false

var sessionExit = false

var configSession = config.NewSession(config.CandidateFile)

var applyingCommit = false

var suppressPager = false

var lastCommandFailed = false

var vppErrorPattern = regexp.MustCompile(`(?m)^[A-Za-z0-9_./ -]{1,60}: (unknown input|unknown interface|unknown|invalid|not found|no such|missing|expected|parse error|out of range)`)

var birdErrorPattern = regexp.MustCompile(`(?m)^(8|9)[0-9]{3} `)

func vppOutputIsError(output string) bool {
	if strings.Contains(output, "unknown input") {
		return true
	}
	return vppErrorPattern.MatchString(output)
}

func birdOutputIsError(output string) bool {
	if strings.Contains(output, "syntax error") {
		return true
	}
	return birdErrorPattern.MatchString(output)
}

var currentUser *User

func initAuditLog() error {
	logDir := "/var/log/floofctl"
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}

	f, err := os.OpenFile(auditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return fmt.Errorf("failed to open audit log: %w", err)
	}
	f.Close()

	return nil
}

func auditLogWrite(level, message string) {
	if !isLoggingSystemEnabled() {
		return
	}

	f, err := os.OpenFile(auditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return
	}
	defer f.Close()

	timestamp := systemNow().Format("2006-01-02 15:04:05")
	username := "unknown"
	if currentUser != nil {
		username = currentUser.Username
	}

	logLine := fmt.Sprintf("%s [%s] %s: %s\n", timestamp, level, username, message)
	f.WriteString(logLine)
}

func auditLogInfo(message string) {
	auditLogWrite("INFO", message)
}

func auditLogCmd(command string) {
	auditLogWrite("CMD", command)
}

func auditLogConfig(command string) {
	auditLogWrite("CONFIG", command)
}

func auditLogInput(input string) {
	fields := strings.Fields(input)
	configuring := currentMode == ConfigurationMode && len(fields) > 0 &&
		(config.IsConfigStatement(input) || isVPPConfigCommand(fields) || fields[0] == "rollback" || len(fields) >= 2 && fields[0] == "backup" && fields[1] == "import")
	if configuring {
		auditLogConfig(redactSecrets(input))
		return
	}
	auditLogCmd(redactSecrets(input))
}

func auditLogCommit(message string) {
	auditLogWrite("COMMIT", message)
}

func auditLogWarn(message string) {
	auditLogWrite("WARN", message)
}

func auditLogError(message string) {
	auditLogWrite("ERROR", message)
}

var cryptHashPattern = regexp.MustCompile(`^"?\$(1|2a|2b|2y|5|6|7|y)\$`)

func isPasswordHash(value string) bool {
	return cryptHashPattern.MatchString(value)
}

func setUnixPassword(username, password string) error {
	var cmd *exec.Cmd
	if isPasswordHash(password) {
		cmd = exec.Command("chpasswd", "-e")
	} else {
		cmd = exec.Command("chpasswd")
	}
	cmd.Stdin = strings.NewReader(username + ":" + password + "\n")
	return cmd.Run()
}

func readShadowHash(username string) string {
	data, err := os.ReadFile(shadowFile)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 2 && fields[0] == username {
			if fields[1] == "!" || fields[1] == "*" || fields[1] == "" {
				return ""
			}
			return fields[1]
		}
	}
	return ""
}

func readAuthorizedKeys(homeDir string) []string {
	data, err := os.ReadFile(homeDir + "/.ssh/authorized_keys")
	if err != nil {
		return nil
	}

	var keys []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		keys = append(keys, line)
	}
	return keys
}

func main() {
	cliSession := "0"
	singleCommand := ""
	confirmRollback := false
	eventDaemon := false

	args := []string{}
	for index := 1; index < len(os.Args); index++ {
		arg := os.Args[index]
		if arg == "--confirm-rollback" {
			confirmRollback = true
		} else if arg == "--eventd" {
			eventDaemon = true
		} else if arg == "-c" && index+1 < len(os.Args) {
			index++
			singleCommand = os.Args[index]
		} else if strings.HasPrefix(arg, "--cli-session=") {
			cliSession = strings.TrimPrefix(arg, "--cli-session=")
		} else if strings.HasPrefix(arg, "--ssh-client=") {
			sshClient = strings.TrimPrefix(arg, "--ssh-client=")
		} else if strings.HasPrefix(arg, "--login-tty=") {
			loginTerminal = strings.TrimPrefix(arg, "--login-tty=")
		} else {
			args = append(args, arg)
		}
	}
	os.Args = append([]string{os.Args[0]}, args...)

	if eventDaemon {
		runEventDaemon()
		return
	}

	if err := initAuditLog(); err != nil {
		fmt.Printf("warning: could not initialize audit log: %v\n", err)
	}

	loadHostname()
	routing.SystemDescription = "FloofOS " + floofosRelease()

	var err error
	currentUser, err = getCurrentUserInfo()
	if currentUser == nil {
		fmt.Printf("error: %v\n", err)
		os.Exit(1)
	}

	if !confirmRollback {
		if err != nil {
			fmt.Printf("warning: could not load user info: %v\n", err)
			auditLogWarn(fmt.Sprintf("Failed to load user info: %v", err))
		}

		loginService, telnetHost = sessionService()
		if !serviceAllowed(currentUser, loginService) {
			fmt.Printf("error: user %s may not log in via %s\n", currentUser.Username, loginService)
			auditLogWarn(fmt.Sprintf("Login via %s denied", loginService))
			logEvent(facilityAuth, severityWarning, "LOGIN_DENIED", "user %s %s, %s is not an allowed service of this user", currentUser.Username, sessionLabel(), loginService)
			os.Exit(1)
		}

		auditLogInfo("Logged in")
		logLogin()
	}

	if confirmRollback {
		currentMode = ConfigurationMode
		runCommitConfirmRollback()
		return
	}

	ignoreJobControl()
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for received := range sigChan {
			if received == syscall.SIGHUP || received == syscall.SIGTERM {
				auditLogInfo("Disconnected")
				logLogout("disconnected")
				os.Exit(0)
			}
		}
	}()

	if singleCommand != "" {
		status := runSingleCommand(singleCommand)
		logLogout("logged out")
		os.Exit(status)
	}

	if cliSession != "1" {
		fmt.Println(loginBanner(currentUser.Username))
	}

	if err := system.RunFirstBootSetup(); err != nil {
		fmt.Printf("warning: first boot setup error: %v\n", err)
	}

	if useInstantHelp {
		runWithInstantHelp()
		logLogout(logoutReason)
		return
	}

	line := liner.NewLiner()
	defer line.Close()

	line.SetCtrlCAborts(true)

	line.SetCompleter(func(currentLine string) []string {
		return completer(currentLine)
	})

	line.SetTabCompletionStyle(liner.TabPrints)

	for {
		prompt := getPrompt()

		input, err := line.Prompt(prompt)
		if err == liner.ErrPromptAborted {
			fmt.Println()
			continue
		} else if err == io.EOF {
			fmt.Println()
			break
		} else if err != nil {
			line.Close()
			line = liner.NewLiner()
			line.SetCtrlCAborts(true)
			line.SetCompleter(func(currentLine string) []string {
				return completer(currentLine)
			})
			line.SetTabCompletionStyle(liner.TabPrints)
			continue
		}

		input = strings.TrimSpace(input)

		if input == "" {
			continue
		}

		if strings.HasSuffix(input, " ?") || input == "?" {
			baseCmd := strings.TrimSuffix(input, " ?")
			baseCmd = strings.TrimSpace(baseCmd)
			if baseCmd != "" {
				line.AppendHistory(input)
				line.AppendHistory(baseCmd)
			} else {
				line.AppendHistory(input)
			}
		} else {
			line.AppendHistory(input)
		}

		input, resolved := resolveCommand(input)
		if !resolved {
			continue
		}

		auditLogInput(input)

		needRestart := processCommand(input, line)
		if sessionExit {
			break
		}
		if needRestart {
			line = liner.NewLiner()
			line.SetCtrlCAborts(true)
			line.SetCompleter(func(currentLine string) []string {
				return completer(currentLine)
			})
			line.SetTabCompletionStyle(liner.TabPrints)
		}
	}

	line.Close()
	logLogout("logged out")
}

func runWithInstantHelp() {
	rl := readline.New()
	defer rl.Close()

	rl.SetHelpHandler(func(line string) {
		expanded, _ := expandCommand(line)
		showHelp(expanded + " ?")
	})

	rl.SetCompleteHandler(func(line string) []string {
		return completer(line)
	})

	for {
		rl.SetPrompt(getPrompt())

		input, err := rl.Readline()
		if err == readline.ErrLogout {
			fmt.Println()
			break
		}
		if err != nil {
			logoutReason = "disconnected"
			break
		}

		input = strings.TrimSpace(input)

		if input == "" {
			continue
		}

		if strings.HasSuffix(input, " ?") || input == "?" {
			continue
		}

		input, resolved := resolveCommand(input)
		if !resolved {
			continue
		}

		auditLogInput(input)

		needRestart := processCommandInstantHelp(input)
		if sessionExit {
			break
		}
		if needRestart {
			continue
		}
	}
}

func leaveConfigurationMode() {
	if pendingChangeCount() > 0 || hasUnsavedChanges {
		fmt.Printf("You have %d uncommitted %s. Commit before exit? (Y/N/Cancel): ", pendingChangeCount(), plural(pendingChangeCount(), "change", "changes"))

		reader := bufio.NewReader(os.Stdin)
		response, _ := reader.ReadString('\n')

		switch strings.ToUpper(strings.TrimSpace(response)) {
		case "Y", "YES":
			fmt.Println("Committing configuration...")
			executeFloofOS("commit")
			if pendingChangeCount() > 0 {
				fmt.Println("Commit failed, staying in configuration mode")
				return
			}
		case "N", "NO":
			configSession.Discard()
			pendingVPPRestore = ""
			hasUnsavedChanges = false
			fmt.Println("Configuration changes discarded")
			if len(pendingVPPCommands()) > 0 {
				fmt.Println("note: VPP commands that already ran stay active until the next reboot")
			}
			pendingVPPChanges = nil
		default:
			fmt.Println("Cancelled. Staying in configuration mode")
			return
		}
	}

	if pendingChangeCount() == 0 {
		configSession.Close()
	}
	currentMode = OperationalMode
	auditLogInfo("Exited configuration mode")
	fmt.Println("Exiting configuration mode")
}

func requestSessionExit() bool {
	if pendingChangeCount() > 0 || hasUnsavedChanges {
		fmt.Printf("You have %d uncommitted %s. Exit anyway? (Y/N): ", pendingChangeCount(), plural(pendingChangeCount(), "change", "changes"))
		reader := bufio.NewReader(os.Stdin)
		response, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToUpper(response)) != "Y" {
			fmt.Println("Cancelled")
			return false
		}
	}

	auditLogInfo("Logged out")
	logLogout("logged out")
	sessionExit = true
	fmt.Println()
	return false
}

func processCommandInstantHelp(input string) bool {
	args := strings.Fields(input)
	if len(args) == 0 {
		return false
	}

	cmd := strings.ToLower(args[0])

	if !applyingCommit && !commandPermitted(args) {
		fmt.Println(permissionDenied())
		return false
	}

	if cmd == "exit" || cmd == "end" || cmd == "quit" || cmd == "q" {
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return false
		}
		if currentMode == ConfigurationMode {
			leaveConfigurationMode()
			return false
		}
		return requestSessionExit()
	}

	if cmd == "configure" || cmd == "conf" || cmd == "config" {
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return false
		}
		if currentMode == OperationalMode {
			enterConfigurationMode()
			fmt.Println("Entering configuration mode")
		}
		return false
	}

	if cmd == "system" && len(args) >= 2 && args[1] == "install" {
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return false
		}
		if currentMode == OperationalMode {
			fmt.Println("error: enter configuration mode first")
			return false
		}
		if currentUser != nil && currentUser.Privilege < PrivilegeAdmin {
			fmt.Println("error: admin privilege required")
			return false
		}
		err := system.RunInstall()
		if err != nil {
			fmt.Printf("error: %v\n", err)
		}
		return true
	}

	if cmd == "system" && len(args) >= 2 && args[1] == "reboot" {
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return false
		}
		rebootSystem(func() (string, error) {
			return bufio.NewReader(os.Stdin).ReadString('\n')
		})
		return false
	}

	if currentMode == OperationalMode && cmd != "show" && cmd != "configure" && cmd != "help" && cmd != "ping" && cmd != "traceroute" && cmd != "system" && cmd != "start" && cmd != "clear" {
		fmt.Println("error: only 'show' commands allowed in operational mode")
		return false
	}

	if cmd == "show" && len(args) == 2 && args[1] == "compare" {
		showCompare()
		return false
	}

	if cmd == "show" && len(args) == 2 && args[1] == "clock" {
		showSystemTime()
		return false
	}

	if cmd == "clear" && len(args) == 1 {
		fmt.Print("\033[H\033[2J")
		return false
	}

	if stageConfigStatement(input) {
		return false
	}

	if cmd == "start" && len(args) >= 2 && args[1] == "shell" {
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return false
		}
		executeStartShell()
		return false
	}

	if cmd == "ping" {
		executePing(args)
		return false
	}

	if cmd == "traceroute" {
		executeTraceroute(args)
		return false
	}

	if cmd == "help" {
		showHelp("")
		return false
	}

	if cmd == "show" && len(args) == 1 {
		showConfiguration()
		return false
	}

	if len(args) >= 2 && args[0] == "show" && args[1] == "bgp" {
		showBGPCommand(args[2:])
		return false
	}

	if len(args) >= 2 && args[0] == "show" && (args[1] == "ospf" || args[1] == "ospfv3") {
		showOSPFCommand(args[1], args[2:])
		return false
	}

	if len(args) >= 2 && args[0] == "show" && args[1] == "bfd" {
		showBFDCommand(args[2:])
		return false
	}

	if len(args) >= 3 && args[0] == "show" && args[1] == "running-config" && isRoutingNamespace(args[2]) {
		showRoutingConfiguration(args[2:])
		return false
	}

	if len(args) == 3 && args[0] == "show" && args[1] == "running-config" && args[2] == "firewall" {
		printWithPager(viewableConfiguration(strings.TrimSuffix(firewallRunningConfig(), "!\n")))
		return false
	}

	line := strings.Join(args, " ")

	if cmd == "system" || (len(args) >= 3 && args[0] == "set" && args[1] == "system") || (len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "time") {
		handleSystemCommandsInstantHelp(line)
		return false
	}

	if isVPPConfigCommand(args) {
		runVPPConfigCommand(args)
		return false
	}

	if handleCustomBIRDCommand(args) {
		return false
	}

	if isBIRDCommand(line) {
		executeBIRD(args)
	} else if isFloofOSCommand(line) {
		executeFloofOS(line)
	} else {
		executeVPP(args)
	}
	return false
}

func commandAllowedInCurrentMode(verb string) bool {
	if currentMode != OperationalMode {
		return true
	}

	for _, allowed := range completionTree["_root_op"] {
		if allowed == verb {
			return true
		}
	}

	switch verb {
	case "exit", "end", "quit", "q", "help":
		return true
	}

	return false
}

func isConfigurationVerb(verb string) bool {
	for _, known := range completionTree["_root_config"] {
		if known == verb {
			return true
		}
	}
	return false
}

func completer(line string) []string {
	words := strings.Fields(line)
	if line == "" || strings.HasSuffix(line, " ") {
		words = append(words, "")
	}

	if len(words) > 1 {
		expanded, _ := expandTokens(words[:len(words)-1])
		words = append(expanded, words[len(words)-1])
	}

	if len(words) > 1 && (!commandAllowedInCurrentMode(words[0]) || !verbPermitted(words[0])) {
		return nil
	}

	if len(words) >= 3 && words[0] == "ping" {
		return prefixMatches(words[:len(words)-1], pingCompletions(words[1:len(words)-1]), words[len(words)-1])
	}

	if len(words) >= 3 && (words[0] == "set" || words[0] == "delete") && (isRoutingNamespace(words[1]) || words[1] == "firewall") {
		interfaces := dataplaneInterfaces()
		if words[1] == "firewall" {
			interfaces = vppInterfaceNames()
		}
		candidates := routing.Complete(words, routingExisting(), interfaces)
		return prefixMatches(words[:len(words)-1], candidates, words[len(words)-1])
	}

	var rootKey string
	if currentMode == OperationalMode {
		rootKey = "_root_op"
	} else {
		rootKey = "_root_config"
	}

	if len(words) == 0 {
		return permittedVerbs(mergeWords(completionTree[rootKey], vppRootWords()))
	}

	var contextKey string
	var prefix string
	var prefixWords []string
	var vppCandidates []string

	if len(words) == 1 {
		contextKey = rootKey
		prefix = words[0]
		prefixWords = []string{}
		vppCandidates = permittedVerbs(vppRootWords())
	} else {
		for i := len(words) - 1; i >= 1; i-- {
			tryKey := strings.Join(words[:i], " ")
			if _, exists := completionTree[tryKey]; exists {
				contextKey = tryKey
				prefix = words[len(words)-1]
				prefixWords = words[:len(words)-1]
				break
			}
		}

		if contextKey == "" {
			if _, exists := completionTree[words[0]]; exists {
				contextKey = words[0]
				prefix = words[len(words)-1]
				prefixWords = words[:len(words)-1]
			}
		}

		if found, matched := vppCompletions(words[:len(words)-1]); matched {
			vppCandidates = found
			if contextKey != strings.Join(words[:len(words)-1], " ") {
				contextKey = ""
			}
			prefix = words[len(words)-1]
			prefixWords = words[:len(words)-1]
		}

		if contextKey == "" && len(vppCandidates) == 0 {
			return nil
		}
	}

	candidates := completionTree[contextKey]
	if contextKey == rootKey {
		candidates = permittedVerbs(candidates)
	}

	if contextKey == "show bgp peer" || contextKey == "clear bgp peer" {
		peerNames := routingPeerNames()
		if len(peerNames) > 0 {
			candidates = append(peerNames, "<peer-name>")
		}
	}

	if (contextKey == "show wireguard keypair" || contextKey == "delete wireguard keypair") && len(words) == 4 {
		candidates = wireguardKeypairNames()
	}

	if contextKey == "set system time-zone" && len(words) == 4 {
		return prefixMatches(prefixWords, timezoneCompletions(prefix), prefix)
	}

	if (contextKey == "set system login user" || contextKey == "delete system login user") && len(words) == 5 {
		candidates = loginUsernames()
	}

	if contextKey == "show system logging user" && len(words) == 5 {
		candidates = listAuditLogUsernames()
	}

	if len(words) == 6 && (words[0] == "set" || words[0] == "delete") && words[1] == "system" && words[2] == "login" && words[3] == "user" {
		candidates = []string{"class", "password", "service", "ssh-key"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 7 && words[1] == "system" && words[2] == "login" && words[3] == "user" && (words[5] == "class" || words[5] == "service") {
		candidates = nil
		if words[0] == "set" && words[5] == "class" {
			for _, class := range loginClasses {
				candidates = append(candidates, class.name)
			}
		}
		if words[5] == "service" {
			for _, service := range loginServices {
				candidates = append(candidates, service.name)
			}
		}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "show" && words[1] == "bgp" && words[2] == "peer" {
		candidates = []string{"summary", "advertised-routes", "received-routes", "rejected-routes", "effective"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "clear" && words[1] == "bgp" && words[2] == "peer" {
		candidates = []string{"soft", "hard"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	return prefixMatches(prefixWords, mergeWords(candidates, vppCandidates), prefix)
}

func prefixMatches(prefixWords []string, candidates []string, prefix string) []string {
	var matches []string
	for _, cmd := range candidates {
		if !strings.HasPrefix(strings.ToLower(cmd), strings.ToLower(prefix)) {
			continue
		}
		if len(prefixWords) > 0 {
			matches = append(matches, strings.Join(prefixWords, " ")+" "+cmd)
		} else {
			matches = append(matches, cmd)
		}
	}

	if len(matches) == 1 && !strings.HasSuffix(matches[0], " ") && !strings.HasSuffix(matches[0], "/") {
		matches[0] = matches[0] + " "
	}

	return matches
}

func getPrompt() string {
	loadHostname()

	hostname := currentHostname
	if hostname == "" {
		hostname = "floof"
	}

	if currentMode == ConfigurationMode {
		return fmt.Sprintf("%s@%s%s# ", promptUsername(), hostname, configMarker())
	}

	return fmt.Sprintf("%s@%s> ", promptUsername(), hostname)
}

func showCompare() {
	if !configSession.Open() {
		return
	}

	followExternalCommits()
	compare := configSession.Compare()
	for _, command := range pendingVPPCommands() {
		compare += "+  " + command + "\n"
	}
	if pendingVPPRestore != "" {
		compare += "#  interface configuration of " + pendingVPPRestore + ", used from the next reboot\n"
	}
	if compare == "" {
		return
	}

	printWithPager(compare)
}

func pendingChangeCount() int {
	count := configSession.Count() + len(pendingVPPCommands())
	if pendingVPPRestore != "" {
		count++
	}
	return count
}

func configMarker() string {
	if !configSession.Open() {
		return "[.]"
	}

	count := pendingChangeCount()
	if count == 0 {
		return "[.]"
	}

	return fmt.Sprintf("[%d]", count)
}

func enterConfigurationMode() {
	currentMode = ConfigurationMode
	resetHelpCache()
	configSession.Begin(renderRunningConfig())
	sessionGeneration = commitGeneration()
	hasUnsavedChanges = configSession.Count() > 0
	warnInheritedCandidate()
	warnPendingCommitConfirm()
}

var (
	commitGenerationPath = rollbackDir + "/0"
	sessionGeneration    time.Time
)

func commitGeneration() time.Time {
	info, err := os.Stat(commitGenerationPath)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func followExternalCommits() bool {
	if !configSession.Open() || applyingCommit {
		return false
	}
	generation := commitGeneration()
	if generation.Equal(sessionGeneration) {
		return false
	}
	sessionGeneration = generation
	pending := configSession.Count() > 0
	configSession.Begin(renderRunningConfig())
	resetHelpCache()
	if pending {
		fmt.Println("warning: another commit changed the configuration, your changes now apply on top of it, see 'show compare'")
	}
	return pending
}

func warnInheritedCandidate() {
	if !configSession.Inherited() || configSession.Count() == 0 {
		return
	}

	fmt.Printf("warning: %d uncommitted %s carried over from a previous session\n", configSession.Count(), plural(configSession.Count(), "change", "changes"))
	fmt.Println("use 'show compare' to review them or 'rollback 0' to discard")
}

func warnPendingCommitConfirm() {
	state, found := pendingCommitConfirm()
	if !found {
		return
	}

	fmt.Printf("warning: a commit by %s is waiting for confirmation until %s\n", state.User, state.Deadline)
	fmt.Println("run 'commit' to confirm it before making further changes")
}

func stageConfigStatement(line string) bool {
	if applyingCommit || currentMode != ConfigurationMode {
		return false
	}

	if !config.IsConfigStatement(line) || runsImmediately(config.Tokenize(line)) {
		return false
	}

	if !configSession.Open() {
		configSession.Begin(renderRunningConfig())
		sessionGeneration = commitGeneration()
	}
	followExternalCommits()

	tokens := config.Tokenize(line)
	if routing.IsGrammar(tokens) {
		stageRoutingStatement(line)
		return true
	}

	candidate := configSession.Candidate()
	removesStaged := false
	if tokens[0] == "delete" && len(tokens) > 1 {
		staged := config.Normalize("set " + strings.Join(tokens[1:], " "))
		for _, statement := range candidate {
			removesStaged = removesStaged || config.Normalize(statement) == staged
		}
	}
	if message, ok := validateStatement(line); !ok && !removesStaged {
		fmt.Println(message)
		return true
	}

	switch {
	case tokens[0] != "delete" || removesStaged || len(config.Remove(candidate, line)) != len(candidate):
		configSession.Stage(line)
	case !isFloofOSHelpTopic(tokens) && isVPPConfigCommand(tokens):
		configSession.Replace(config.Apply(candidate, line))
	default:
		fmt.Println("warning: statement not found")
	}
	hasUnsavedChanges = pendingChangeCount() > 0
	return true
}

func runsImmediately(tokens []string) bool {
	switch {
	case len(tokens) >= 3 && (tokens[0] == "create" || tokens[0] == "delete") && tokens[1] == "wireguard" && tokens[2] == "keypair":
		return true
	case len(tokens) >= 3 && tokens[0] == "set" && tokens[1] == "system" && tokens[2] == "clock":
		return true
	}
	return false
}

func statementRank(statement string) int {
	ranks := []struct {
		prefix string
		rank   int
	}{
		{"set hostname", 30},
		{"set system login", 40},
		{"set system", 32},
		{"set service", 50},
	}

	for _, entry := range ranks {
		if statement == entry.prefix || strings.HasPrefix(statement, entry.prefix+" ") {
			return entry.rank
		}
	}

	return 70
}

func captureOutput(run func()) string {
	original := os.Stdout

	reader, writer, err := os.Pipe()
	if err != nil {
		run()
		return ""
	}

	os.Stdout = writer

	captured := make(chan string)
	go func() {
		var buffer bytes.Buffer
		io.Copy(&buffer, reader)
		captured <- buffer.String()
	}()

	run()

	writer.Close()
	os.Stdout = original
	return <-captured
}

type helpLevel struct {
	keywords     map[string]bool
	expectsValue bool
	freeform     bool
	acceptsEnter bool
	text         string
}

var helpLevelCache = map[string]helpLevel{}

func resetHelpCache() {
	helpLevelCache = map[string]helpLevel{}
}

func inspectHelp(prefix string) helpLevel {
	if cached, found := helpLevelCache[prefix]; found {
		return cached
	}

	previousPager := suppressPager
	previousMode := currentMode
	suppressPager = true
	currentMode = ConfigurationMode
	output := captureOutput(func() { showHelp(prefix + " ?") })
	suppressPager = previousPager
	currentMode = previousMode

	level := helpLevel{keywords: map[string]bool{}, text: output}

	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Usage:") || strings.Contains(line, "Example") {
			level.freeform = true
			continue
		}

		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		token := fields[0]
		switch {
		case token == "<cr>":
			level.acceptsEnter = true
		case strings.HasPrefix(strings.TrimLeft(token, `"`), "<"), len(fields) == 1:
			level.expectsValue = true
		default:
			level.keywords[token] = true
		}
	}

	helpLevelCache[prefix] = level
	return level
}

func validateStatement(statement string) (string, bool) {
	tokens := config.Tokenize(statement)
	if routing.IsGrammar(tokens) {
		if _, err := routing.Parse(statement); err != nil {
			return err.Error(), false
		}
		return "", true
	}

	if len(tokens) < 2 || !isFloofOSHelpTopic(tokens) {
		return "", true
	}

	if problem := statementValueProblem(tokens); problem != "" {
		return problem, false
	}

	for position := 1; position < len(tokens); position++ {
		level := inspectHelp(strings.Join(tokens[:position], " "))

		if level.freeform {
			return "", true
		}

		if level.keywords[tokens[position]] {
			continue
		}

		if level.expectsValue || len(level.keywords) == 0 {
			continue
		}

		return fmt.Sprintf("unknown input `%s?'", tokens[position]), false
	}

	if statementIsIncomplete(tokens) {
		return "syntax error: incomplete command", false
	}

	return "", true
}

var hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func addressProblem(what, value string) string {
	if address, err := netip.ParseAddr(value); err != nil || address.Zone() != "" {
		return fmt.Sprintf("invalid %s '%s' (expected an IPv4 or IPv6 address)", what, value)
	}
	return ""
}

func numberProblem(what, value string, low, high int) string {
	if number, err := strconv.Atoi(value); err != nil || number < low || number > high {
		return fmt.Sprintf("invalid %s '%s' (%d-%d)", what, value, low, high)
	}
	return ""
}

func systemValueProblem(tokens []string) string {
	if len(tokens) < 4 || tokens[0] != "set" {
		return ""
	}
	value := tokens[len(tokens)-1]

	if len(tokens) >= 5 && tokens[1] == "system" && tokens[2] == "logging" && tokens[3] == "host" {
		if problem := addressProblem("syslog host", tokens[4]); problem != "" || len(tokens) != 7 {
			return problem
		}
		switch tokens[5] {
		case "port":
			return numberProblem("port", value, 1, 65535)
		case "transport":
			if value != "udp" && value != "tcp" {
				return fmt.Sprintf("invalid transport '%s' (udp or tcp)", value)
			}
		case "severity":
			if severityLevel(value) < 0 {
				return fmt.Sprintf("invalid severity '%s' (%s)", value, strings.Join(severityNames, ", "))
			}
		case "source-address":
			return addressProblem("source-address", value)
		}
		return ""
	}

	switch path := strings.Join(tokens[1:len(tokens)-1], " "); path {
	case "system name-server":
		return addressProblem("name server", value)
	case "system ntp server":
		if _, err := netip.ParseAddr(value); err != nil && !hostNamePattern.MatchString(value) {
			return fmt.Sprintf("invalid NTP server '%s' (expected an IP address or a host name)", value)
		}
	case "system time-zone":
		if !isValidTimezone(value) {
			return fmt.Sprintf("unknown timezone '%s', type 'set system time-zone ?' for the list", value)
		}
	case "system login protection max-retry", "system login protection ban-time", "system login protection find-time":
		number, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Sprintf("invalid number '%s'", value)
		}
		if err := security.CheckProtectionValue(tokens[4], number); err != nil {
			return err.Error()
		}
	case "service ssh port", "service telnet port":
		return numberProblem("port", value, 1, 65535)
	case "service ssh rate-limit", "service telnet rate-limit":
		return numberProblem("rate-limit", value, 1, 1000)
	case "service ssh listen-address", "service telnet listen-address":
		return addressProblem("listen-address", value)
	}
	return ""
}

func statementValueProblem(tokens []string) string {
	if problem := systemValueProblem(tokens); problem != "" {
		return problem
	}
	switch {
	case len(tokens) == 3 && tokens[0] == "set" && tokens[1] == "hostname":
		return hostnameProblem(tokens[2])
	case len(tokens) >= 4 && tokens[1] == "system" && tokens[2] == "login":
		return loginStatementProblem(tokens)
	case len(tokens) == 5 && tokens[0] == "set" && tokens[1] == "service" && tokens[2] == "snmp" && tokens[3] == "community":
		if err := snmp.ValidateCommunity(strings.Trim(tokens[4], "\"")); err != nil {
			return err.Error()
		}
	}
	return ""
}

func statementIsIncomplete(tokens []string) bool {
	level := inspectHelp(strings.Join(tokens, " "))

	if level.acceptsEnter || level.freeform {
		return false
	}

	if len(tokens) >= 2 && level.text == inspectHelp(strings.Join(tokens[:len(tokens)-1], " ")).text {
		return false
	}

	return len(level.keywords) > 0 || level.expectsValue
}

func validateCandidate(statements []string, checkOnly bool) bool {
	failed := 0

	for _, statement := range statements {
		if message, ok := validateStatement(statement); !ok {
			fmt.Printf("error: %s\n", statement)
			fmt.Printf("  %s\n", message)
			failed++
		}
	}

	for _, problem := range candidateProblems(configSession.Candidate()) {
		fmt.Printf("error: %s\n", problem)
		failed++
	}

	if failed == 0 && routingPending(configSession.Candidate()) && !checkRouting(configSession.Candidate(), checkOnly) {
		failed++
	}

	if failed == 0 && !checkFirewall(configSession.Candidate()) {
		failed++
	}

	if failed > 0 {
		fmt.Println("error: configuration check-out failed")
		return false
	}

	return true
}

func candidateProblems(candidate []string) []string {
	var problems []string
	transports := map[string]string{}
	var sources []string
	snmpCommunity := false
	var snmpOptions []string
	telnetEnabled := false
	var telnetOptions []string

	for _, statement := range candidate {
		tokens := config.Tokenize(statement)
		switch {
		case len(tokens) == 7 && tokens[1] == "system" && tokens[2] == "logging" && tokens[3] == "host" && tokens[5] == "transport":
			transports[tokens[4]] = tokens[6]
		case len(tokens) == 7 && tokens[1] == "system" && tokens[2] == "logging" && tokens[3] == "host" && tokens[5] == "source-address":
			sources = append(sources, tokens[4])
		case len(tokens) >= 5 && tokens[0] == "set" && tokens[1] == "service" && tokens[2] == "snmp":
			if tokens[3] == "community" {
				snmpCommunity = true
			} else {
				snmpOptions = append(snmpOptions, tokens[3])
			}
		case len(tokens) == 3 && tokens[0] == "set" && tokens[1] == "service" && tokens[2] == "telnet":
			telnetEnabled = true
		case len(tokens) == 5 && tokens[0] == "set" && tokens[1] == "service" && tokens[2] == "telnet":
			telnetOptions = append(telnetOptions, tokens[3])
		}
	}

	for _, host := range sources {
		if transports[host] == "tcp" {
			problems = append(problems, fmt.Sprintf("system logging host %s: source-address only works with transport udp", host))
		}
	}
	if len(snmpOptions) > 0 && !snmpCommunity {
		problems = append(problems, fmt.Sprintf("service snmp %s needs a community, set service snmp community <STRING> to enable the agent", snmpOptions[0]))
	}
	if len(telnetOptions) > 0 && !telnetEnabled {
		problems = append(problems, fmt.Sprintf("service telnet %s has no effect while telnet is disabled, set service telnet to enable it", telnetOptions[0]))
	}
	return append(problems, loginProblems(configSession.Active(), candidate)...)
}

func applyStatement(statement string) (string, bool) {
	lastCommandFailed = false

	output := captureOutput(func() { processCommandInstantHelp(statement) })

	if lastCommandFailed {
		return output, false
	}

	for _, outputLine := range strings.Split(output, "\n") {
		lowered := strings.ToLower(strings.TrimSpace(outputLine))
		for _, marker := range []string{"error", "unknown input", "usage:"} {
			if strings.HasPrefix(lowered, marker) {
				return output, false
			}
		}
	}

	return output, true
}

const commitConfirmUnit = "floofos-commit-confirm"

var commitConfirmFile = "/var/lib/floofctl/commit-confirm.json"

type commitConfirmState struct {
	Statements []string `json:"statements"`
	Tail       []string `json:"tail"`
	Deadline   string   `json:"deadline"`
	User       string   `json:"user"`
}

func matchesStatementPattern(tokens []string, pattern string) bool {
	want := strings.Fields(pattern)
	if len(tokens) < len(want) {
		return false
	}

	for index, token := range want {
		if token != "*" && token != tokens[index] {
			return false
		}
	}

	return true
}

func vppDeleteForm(statement string) (string, bool) {
	tokens := strings.Fields(statement)

	switch {
	case matchesStatementPattern(tokens, "set interface ip address") && len(tokens) == 6,
		matchesStatementPattern(tokens, "set interface ip6 address") && len(tokens) == 6,
		matchesStatementPattern(tokens, "set ip arp") && len(tokens) >= 6,
		matchesStatementPattern(tokens, "set bridge-domain arp entry") && len(tokens) >= 7,
		matchesStatementPattern(tokens, "set acl-plugin interface") && len(tokens) >= 7:
		return statement + " del", true

	case matchesStatementPattern(tokens, "set interface state") && len(tokens) == 5:
		if tokens[4] != "up" {
			return "", false
		}
		return strings.Join(tokens[:4], " ") + " down", true

	case matchesStatementPattern(tokens, "set interface mpls") && len(tokens) == 5:
		return strings.Join(tokens[:4], " ") + " disable", true

	case matchesStatementPattern(tokens, "set urpf") && len(tokens) == 6:
		return fmt.Sprintf("set urpf %s %s off %s", tokens[2], tokens[3], tokens[5]), true
	}

	return "", false
}

func deleteFormFor(statement string) (string, bool) {
	if isFloofOSHelpTopic(strings.Fields(statement)) {
		form := config.DeleteForm(statement)
		return form, form != ""
	}

	return vppDeleteForm(statement)
}

func objectPrefix(statement string) string {
	tokens := strings.Fields(statement)

	if len(tokens) >= 5 && tokens[0] == "set" && tokens[1] == "system" && tokens[2] == "login" && tokens[3] == "user" {
		return strings.Join(tokens[:5], " ")
	}

	return ""
}

func objectSurvives(target []string, prefix string) bool {
	for _, statement := range target {
		if statement == prefix || strings.HasPrefix(statement, prefix+" ") {
			return true
		}
	}
	return false
}

func orderedStatements(changes []config.Change, target []string) ([]string, []string) {
	if len(changes) == 0 {
		return nil, nil
	}

	var pending []string
	var unsupported []string
	collapsed := map[string]bool{}

	for _, change := range changes {
		if change.Kind != config.ChangeRemoved {
			continue
		}

		prefix := objectPrefix(change.Old)
		if prefix != "" && !objectSurvives(target, prefix) {
			if collapsed[prefix] {
				continue
			}
			collapsed[prefix] = true
			pending = append(pending, "delete "+strings.TrimPrefix(strings.TrimPrefix(prefix, "set "), "create "))
			continue
		}

		form, supported := deleteFormFor(change.Old)
		if !supported {
			unsupported = append(unsupported, change.Old)
			continue
		}

		pending = append(pending, form)
	}

	var updates []string
	for _, change := range changes {
		if change.Kind == config.ChangeAdded || change.Kind == config.ChangeModified {
			updates = append(updates, change.New)
		}
	}

	position := map[string]int{}
	for index, statement := range target {
		position[config.Normalize(statement)] = index
	}
	sort.SliceStable(updates, func(i, j int) bool {
		first, second := statementRank(updates[i]), statementRank(updates[j])
		if first != second {
			return first < second
		}
		return first == 70 && position[updates[i]] < position[updates[j]]
	})

	return append(pending, updates...), unsupported
}

func pendingStatements() ([]string, []string) {
	return orderedStatements(configSession.Changes(), configSession.Candidate())
}

var vppcfgConfigFile = "/etc/vpp/config/vppcfg.vpp"

func warnAbsentInterfaceConfig() {
	data, err := os.ReadFile(vppcfgConfigFile)
	if err != nil {
		return
	}

	const marker = "comment { floofos-absent: "

	var dropped []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, marker) {
			dropped = append(dropped, strings.TrimSuffix(strings.TrimPrefix(line, marker), " }"))
		}
	}

	if len(dropped) == 0 {
		return
	}

	fmt.Printf("warning: this commit drops %d saved lines for interfaces that are not present:\n", len(dropped))
	for _, line := range dropped {
		fmt.Printf("  %s\n", line)
	}
	fmt.Println("Use 'rollback' to get them back")
}

func reportUnsupportedRemovals(unsupported []string) {
	for _, statement := range unsupported {
		fmt.Printf("error: cannot remove '%s' automatically\n", statement)
		fmt.Println("  no reverse command is known for this setting")
	}
}

func scheduleCommitConfirm(minutes int) error {
	stopCommitConfirmTimer()
	os.Remove(commitConfirmFile)

	statements := configSession.Active()
	if len(statements) == 0 {
		statements = renderRunningConfig()
	}

	state := commitConfirmState{
		Statements: statements,
		Tail:       append([]string{}, readTailJournal()...),
		Deadline:   systemNow().Add(time.Duration(minutes) * time.Minute).Format(time.RFC3339),
		User:       promptUsername(),
	}

	if err := os.MkdirAll(filepath.Dir(commitConfirmFile), 0755); err != nil {
		return err
	}

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	if err := os.WriteFile(commitConfirmFile, data, 0600); err != nil {
		return err
	}

	binary, err := os.Executable()
	if err != nil {
		binary = "/usr/bin/floof-cli"
	}

	schedule := exec.Command("systemd-run",
		"--unit="+commitConfirmUnit,
		fmt.Sprintf("--on-active=%dmin", minutes),
		"--timer-property=AccuracySec=1s",
		"/sbin/ip", "netns", "exec", "dataplane", binary, "--confirm-rollback")

	if output, err := schedule.CombinedOutput(); err != nil {
		os.Remove(commitConfirmFile)
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}

	return nil
}

func stopCommitConfirmTimer() {
	exec.Command("systemctl", "stop", commitConfirmUnit+".timer").Run()
	exec.Command("systemctl", "stop", commitConfirmUnit+".service").Run()
	exec.Command("systemctl", "reset-failed", commitConfirmUnit+".service").Run()
}

func cancelCommitConfirm() bool {
	if _, err := os.Stat(commitConfirmFile); err != nil {
		return false
	}

	stopCommitConfirmTimer()
	os.Remove(commitConfirmFile)
	return true
}

func pendingCommitConfirm() (commitConfirmState, bool) {
	var state commitConfirmState

	data, err := os.ReadFile(commitConfirmFile)
	if err != nil {
		return state, false
	}

	if err := json.Unmarshal(data, &state); err != nil {
		return state, false
	}

	return state, true
}

func runCommitConfirmRollback() {
	state, found := pendingCommitConfirm()
	if !found {
		return
	}

	os.Remove(commitConfirmFile)
	auditLogWarn(fmt.Sprintf("Commit confirmation from %s expired, rolling back", state.User))
	logEvent(facilityUser, severityWarning, "COMMIT_CONFIRM_EXPIRED", "commit by %s was not confirmed before %s, restoring the previous configuration", state.User, state.Deadline)

	changes := config.Diff(renderRunningConfig(), state.Statements)
	pending, unsupported := orderedStatements(changes, state.Statements)

	for _, statement := range unsupported {
		fmt.Printf("warning: cannot restore the removal of '%s' automatically\n", statement)
	}

	applyRouting(state.Statements)

	if state.Tail != nil && strings.Join(state.Tail, "\n") != strings.Join(readTailJournal(), "\n") {
		writeTailJournal(state.Tail)
		fmt.Println("warning: VPP commands saved by the unconfirmed commit stay active until the next reboot")
	}

	applyingCommit = true
	for _, statement := range pending {
		if !routing.IsGrammar(config.Tokenize(statement)) {
			applyStatement(statement)
		}
	}
	applyingCommit = false
	applyFirewall(state.Statements)

	executeFloofOS("commit")
	auditLogCommit("Rolled back to the configuration before the unconfirmed commit")
}

func commitCheck() {
	if !configSession.Open() {
		fmt.Println("configuration check succeeds")
		return
	}

	pending, unsupported := pendingStatements()
	if len(unsupported) > 0 {
		reportUnsupportedRemovals(unsupported)
		fmt.Println("error: configuration check-out failed")
		return
	}

	if validateCandidate(pending, true) {
		fmt.Println("configuration check succeeds")
	}
}

func applyCandidate() bool {
	pending, unsupported := pendingStatements()

	if len(unsupported) > 0 {
		reportUnsupportedRemovals(unsupported)
		fmt.Println("error: configuration check-out failed")
		return false
	}

	if len(pending) == 0 && !routingPending(configSession.Candidate()) {
		return true
	}

	if !validateCandidate(pending, false) {
		return false
	}

	if !applyRouting(configSession.Candidate()) {
		return false
	}

	applyingCommit = true
	defer func() { applyingCommit = false }()

	failed := 0
	for _, statement := range pending {
		if routing.IsGrammar(config.Tokenize(statement)) {
			continue
		}

		output, ok := applyStatement(statement)
		if ok {
			for _, outputLine := range strings.Split(output, "\n") {
				trimmed := strings.TrimSpace(outputLine)
				if strings.HasPrefix(strings.ToLower(trimmed), "warning:") {
					fmt.Printf("warning: %s\n  %s\n", statement, strings.TrimSpace(trimmed[len("warning:"):]))
				}
			}
			continue
		}

		failed++
		fmt.Printf("error: %s\n", statement)
		for _, outputLine := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
			if strings.TrimSpace(outputLine) != "" {
				fmt.Printf("  %s\n", outputLine)
			}
		}
	}

	if failed > 0 {
		configSession.Begin(renderRunningConfig())
		fmt.Printf("error: %d of %d statements failed\n", failed, len(pending))
		return false
	}

	return true
}

func processCommand(line string, liner *liner.State) bool {
	args := strings.Fields(line)
	if len(args) == 0 {
		return false
	}

	cmd := args[0]

	if !commandPermitted(args) {
		fmt.Println(permissionDenied())
		return false
	}

	isFloofOSHelp := false
	if strings.HasSuffix(line, " ?") {
		if (cmd == "rollback" && len(args) == 2 && args[1] == "?") ||
			(cmd == "backup" && len(args) == 3 && args[1] == "restore" && args[2] == "?") {
			isFloofOSHelp = true
		}
	}

	if !isFloofOSHelp && (strings.HasSuffix(line, " ?") || line == "?") {
		showHelp(line)
		return false
	}

	switch cmd {
	case "configure", "conf", "config":
		if currentMode == OperationalMode {
			enterConfigurationMode()
			auditLogInfo("Entered configuration mode")
		}
		return false

	case "exit", "end", "quit", "q":
		if currentMode == ConfigurationMode {
			leaveConfigurationMode()
			return false
		}

		return requestSessionExit()

	case "help":
		showHelp("")
		return false
	}

	if cmd == "system" && len(args) >= 2 && args[1] == "install" {
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return false
		}
		if currentMode == OperationalMode {
			fmt.Println("error: 'system install' requires configuration mode")
			fmt.Println("Use 'configure' to enter configuration mode first")
			return false
		}
		if currentUser.Privilege < PrivilegeAdmin {
			fmt.Println("error: admin privilege required for system installation")
			return false
		}
		liner.Close()
		err := system.RunInstall()
		if err != nil {
			fmt.Printf("error: %v\n", err)
		}
		return true
	}

	if currentMode == OperationalMode && cmd != "show" && cmd != "configure" && cmd != "help" && cmd != "ping" && cmd != "traceroute" && cmd != "system" && cmd != "start" && cmd != "clear" {
		fmt.Println("error: only 'show' commands allowed in operational mode")
		fmt.Println("Use 'configure' to enter configuration mode")
		return false
	}

	if cmd == "show" && len(args) == 2 && args[1] == "compare" {
		showCompare()
		return false
	}

	if cmd == "show" && len(args) == 2 && args[1] == "clock" {
		showSystemTime()
		return false
	}

	if cmd == "clear" && len(args) == 1 {
		fmt.Print("\033[H\033[2J")
		return false
	}

	if stageConfigStatement(line) {
		return false
	}

	if cmd == "start" && len(args) >= 2 && args[1] == "shell" {
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return false
		}
		executeStartShell()
		return false
	}

	if cmd == "ping" {
		executePing(args)
		return false
	}

	if cmd == "traceroute" {
		executeTraceroute(args)
		return false
	}

	if len(args) >= 2 && args[0] == "show" && args[1] == "bgp" {
		showBGPCommand(args[2:])
		return false
	}

	if len(args) >= 2 && args[0] == "show" && (args[1] == "ospf" || args[1] == "ospfv3") {
		showOSPFCommand(args[1], args[2:])
		return false
	}

	if len(args) >= 2 && args[0] == "show" && args[1] == "bfd" {
		showBFDCommand(args[2:])
		return false
	}

	if len(args) >= 3 && args[0] == "show" && args[1] == "running-config" && isRoutingNamespace(args[2]) {
		showRoutingConfiguration(args[2:])
		return false
	}

	if len(args) == 3 && args[0] == "show" && args[1] == "running-config" && args[2] == "firewall" {
		printWithPager(viewableConfiguration(strings.TrimSuffix(firewallRunningConfig(), "!\n")))
		return false
	}

	if args[0] == "system" || (len(args) >= 3 && args[0] == "set" && args[1] == "system") || (len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "time") {
		handleSystemCommands(line, liner)
		return false
	}

	if isVPPConfigCommand(args) {
		runVPPConfigCommand(args)
		return false
	}

	if handleCustomBIRDCommand(args) {
		return false
	}

	if isBIRDCommand(line) {
		executeBIRD(args)
	} else if isFloofOSCommand(line) {
		executeFloofOS(line)
	} else {
		executeVPP(args)
	}

	return false
}

func helpText(word, description string) string {
	if len(word) >= 40 {
		return fmt.Sprintf("  %s\n%s%s\n", word, strings.Repeat(" ", 42), description)
	}
	return strings.TrimRight(fmt.Sprintf("  %-40s%s", word, description), " ") + "\n"
}

func helpRow(word, description string) {
	fmt.Print(helpText(word, description))
}

func vppHelp(words ...string) string {
	output, err := exec.Command("vppctl", append(words, "?")...).CombinedOutput()
	text := strings.Trim(string(output), "\n")
	if err != nil || strings.TrimSpace(text) == "" {
		return ""
	}
	return text + "\n"
}

func showLoggingHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("audit", "CLI audit log of every command (default: enable)")
		helpRow("host", "Remote syslog server, repeat for more than one")
		helpRow("routing", "BGP, OSPF and BFD events and BIRD messages (default: enable)")
	case (args[0] == "audit" || args[0] == "routing") && len(args) == 1:
		helpRow("enable", "Turn on (default)")
		helpRow("disable", "Turn off")
	case (args[0] == "audit" || args[0] == "routing") && len(args) == 2:
		helpRow("<cr>", "Apply configuration")
	case args[0] == "host" && len(args) == 1:
		helpRow("<ip-address>", "IPv4 or IPv6 address of the syslog server")
	case args[0] == "host" && len(args) == 2:
		helpRow("<cr>", "Apply configuration")
		helpRow("port", "Destination port (default: 514)")
		helpRow("severity", "Lowest severity sent to this host (default: info)")
		helpRow("source-address", "Source address of the syslog messages, udp only")
		helpRow("transport", "udp or tcp (default: udp)")
	case args[0] == "host" && len(args) == 3:
		switch args[2] {
		case "port":
			helpRow("<1-65535>", "Destination port")
		case "severity":
			for _, name := range severityNames {
				helpRow(name, "Send "+name+" and more severe messages")
			}
		case "source-address":
			helpRow("<ip-address>", "Address of this router")
		case "transport":
			helpRow("tcp", "TCP, messages are queued while the server is down")
			helpRow("udp", "UDP (default)")
		default:
			fmt.Printf("unknown input `%s?'\n", args[2])
		}
	case args[0] == "host" && len(args) == 4:
		helpRow("<cr>", "Apply configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func showSystemDeleteHelp(args []string) {
	if len(args) > 0 && args[0] == "login" {
		showLoginDeleteHelp(args[1:])
		return
	}

	switch {
	case len(args) == 0:
		helpRow("logging", "Reset logging to its default and remove every syslog host")
		helpRow("login", "Delete users or reset login protection")
		helpRow("name-server", "Remove every name server, or one")
		helpRow("ntp", "Remove every NTP server, or one")
		helpRow("time-zone", "Reset the time zone to its default ("+defaultTimezone+")")
	case args[0] == "logging" && len(args) == 1:
		helpRow("<cr>", "Reset logging to its default (audit and routing enabled, no syslog hosts)")
		helpRow("audit", "Turn the CLI audit log back on")
		helpRow("host", "Remove one syslog host or one of its settings")
		helpRow("routing", "Turn routing logging back on")
	case args[0] == "logging" && args[1] == "host" && len(args) == 2:
		for _, host := range loadSyslogHosts() {
			helpRow(host.Address, "Syslog host")
		}
		helpRow("<ip-address>", "Syslog host to remove")
	case args[0] == "logging" && args[1] == "host" && len(args) == 3:
		helpRow("<cr>", "Remove this syslog host")
		helpRow("port", "Reset the port to 514")
		helpRow("severity", "Reset the severity to info")
		helpRow("source-address", "Remove the source address")
		helpRow("transport", "Reset the transport to udp")
	case args[0] == "name-server" && len(args) == 1:
		helpRow("<cr>", "Remove every name server")
		for _, server := range nameServers() {
			helpRow(server, "Name server")
		}
	case args[0] == "ntp" && len(args) == 1:
		helpRow("<cr>", "Remove every NTP server")
		helpRow("server", "Remove one NTP server")
	case args[0] == "ntp" && args[1] == "server" && len(args) == 2:
		for _, server := range ntpServers() {
			helpRow(server, "NTP server")
		}
		helpRow("<address>", "NTP server to remove")
	case args[0] == "time-zone" && len(args) == 1:
		helpRow("<cr>", "Reset the time zone to its default ("+defaultTimezone+")")
	case args[0] == "logging" && (len(args) == 2 && (args[1] == "audit" || args[1] == "routing") || len(args) == 4 && args[1] == "host"),
		args[0] == "name-server" && len(args) == 2,
		args[0] == "ntp" && len(args) == 3 && args[1] == "server":
		helpRow("<cr>", "Delete configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func showServiceHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("snmp", "SNMP agent, enabled by a community")
		helpRow("ssh", "SSH server")
		helpRow("telnet", "Telnet server (default: disabled)")
	case args[0] == "telnet":
		showTelnetHelp(args[1:])
	case args[0] == "ssh" && len(args) == 1:
		helpRow("listen-address", "Address the SSH server listens on (default: every address)")
		helpRow("password-auth", "Password authentication (default: enable)")
		helpRow("port", "TCP port (default: 22)")
		helpRow("rate-limit", fmt.Sprintf("New connections per minute (default: %d)", security.DefaultSSHRateLimit))
		helpRow("root-login", "Root login (default: disable)")
	case args[0] == "ssh" && len(args) == 2:
		switch args[1] {
		case "port":
			helpRow("<1-65535>", "TCP port")
		case "rate-limit":
			helpRow("<1-1000>", "New connections per minute")
		case "root-login", "password-auth":
			helpRow("enable", "Turn on")
			helpRow("disable", "Turn off")
		case "listen-address":
			helpRow("<ip-address>", "IPv4 or IPv6 address, repeat for more than one")
		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
		}
	case args[0] == "ssh" && len(args) == 3:
		helpRow("<cr>", "Apply configuration")
	case args[0] == "snmp" && len(args) == 1:
		helpRow("community", "Read-only community, enables the agent")
		helpRow("contact", "System contact")
		helpRow("location", "System location")
	case args[0] == "snmp" && len(args) == 2:
		switch args[1] {
		case "community":
			helpRow("<string>", "1-32 characters: letters, digits and _.@%+=:-")
		case "contact", "location":
			helpRow("<text>", "Text, in double quotes when it contains spaces")
		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
		}
	case args[0] == "snmp" && len(args) >= 3 && (args[1] == "contact" || args[1] == "location" || len(args) == 3 && args[1] == "community"):
		helpRow("<cr>", "Apply configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func showHelp(line string) {
	baseCmd := strings.TrimSpace(strings.TrimSuffix(line, "?"))
	baseCmd = strings.TrimSpace(baseCmd)

	if baseCmd != "" {
		args := strings.Fields(baseCmd)

		if !verbPermitted(args[0]) {
			fmt.Println(permissionDenied())
			return
		}

		if !commandAllowedInCurrentMode(args[0]) {
			if isConfigurationVerb(args[0]) {
				fmt.Printf("error: '%s' is available in configuration mode only\n", args[0])
			} else {
				fmt.Printf("unknown input `%s?'\n", args[0])
			}
			return
		}

		if len(args) == 1 && args[0] == "set" {
			var output strings.Builder
			output.WriteString(helpText("firewall", "Control plane protection and transit filters"))
			output.WriteString(helpText("hostname", "Router hostname"))
			output.WriteString(helpText("protocols", "Routing protocols (BGP, OSPF, OSPFv3, BFD)"))
			output.WriteString(helpText("routing-options", "Routing options shared by all protocols"))
			output.WriteString(helpText("service", "SSH server, telnet server and SNMP agent"))
			output.WriteString(helpText("system", "Time, name servers, logging and users"))
			output.WriteString(vppHelp("set"))
			printWithPager(output.String())
			return
		}

		if len(args) >= 2 && (args[0] == "set" || args[0] == "delete") && (isRoutingNamespace(args[1]) || args[1] == "firewall") {
			text, err := routing.Help(strings.Join(config.Tokenize(baseCmd), " "), routingExisting())
			if err != nil {
				fmt.Println(err)
				return
			}
			printWithPager(text)
			return
		}

		if len(args) >= 2 && args[0] == "set" && args[1] == "service" {
			showServiceHelp(args[2:])
			return
		}

		if len(args) == 1 && args[0] == "start" {
			helpRow("shell", "Linux shell")
			return
		}

		if len(args) == 2 && args[0] == "start" && args[1] == "shell" {
			helpRow("<cr>", "Start a Linux shell session")
			return
		}

		if len(args) >= 2 && args[0] == "set" && args[1] == "hostname" {
			switch len(args) {
			case 2:
				fmt.Println("  <hostname>                              New hostname for this router")
			case 3:
				fmt.Println("  <cr>                                    Apply the new hostname")
			default:
				fmt.Printf("unknown input `%s?'\n", args[3])
			}
			return
		}

		if len(args) == 2 && args[0] == "set" && args[1] == "system" {
			helpRow("clock", "Date and time, set by hand")
			helpRow("logging", "Event log, CLI audit log and remote syslog")
			helpRow("login", "CLI users, classes and login protection")
			helpRow("name-server", "DNS server used by the router")
			helpRow("ntp", "NTP time synchronization")
			helpRow("time-zone", "Time zone")
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "name-server" {
			switch len(args) {
			case 3:
				helpRow("<ip-address>", "IPv4 or IPv6 address, repeat for up to 3 servers")
			case 4:
				helpRow("<cr>", "Apply configuration")
			default:
				fmt.Printf("unknown input `%s?'\n", args[4])
			}
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "time-zone" {
			if len(args) == 3 {
				printWithPager(timezoneHelp(""))
				return
			}
			if len(args) > 4 {
				fmt.Printf("unknown input `%s?'\n", args[4])
				return
			}
			if isValidTimezone(args[3]) {
				fmt.Println("  <cr>                                    Apply this timezone")
				return
			}
			zones := timezoneHelp(args[3])
			if zones == "" {
				fmt.Printf("unknown input `%s?'\n", args[3])
				return
			}
			printWithPager(zones)
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "clock" {
			switch len(args) {
			case 3:
				fmt.Println("  <YYYY-MM-DD>                            Date")
			case 4:
				fmt.Println("  <HH:MM:SS>                              Time of day, 24-hour clock")
			case 5:
				fmt.Println("  <cr>                                    Apply date and time")
			default:
				fmt.Printf("unknown input `%s?'\n", args[5])
			}
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "logging" {
			showLoggingHelp(args[3:])
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "login" {
			showLoginHelp(args[3:])
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "ntp" {
			switch {
			case len(args) == 3:
				helpRow("server", "NTP server, repeat for more than one")
			case args[3] != "server":
				fmt.Printf("unknown input `%s?'\n", args[3])
			case len(args) == 4:
				helpRow("<address>", "NTP server address or hostname")
			case len(args) == 5:
				helpRow("<cr>", "Apply configuration")
			default:
				fmt.Printf("unknown input `%s?'\n", args[5])
			}
			return
		}

		if len(args) == 1 && args[0] == "show" {
			var output strings.Builder
			output.WriteString(helpText("<cr>", "Running configuration"))
			output.WriteString(helpText("backups", "Exported configuration backups"))
			output.WriteString(helpText("bfd", "BFD sessions"))
			output.WriteString(helpText("bgp", "BGP sessions, peers, BMP stations and events"))
			output.WriteString(helpText("chassis", "Hardware inventory, fans, temperatures and power"))
			output.WriteString(helpText("compare", "Uncommitted changes"))
			output.WriteString(helpText("firewall", "Control plane protection, filters and firewall log"))
			output.WriteString(helpText("ospf", "OSPFv2 neighbors, interfaces and database"))
			output.WriteString(helpText("ospfv3", "OSPFv3 neighbors, interfaces and database"))
			output.WriteString(helpText("protocols", "BIRD protocol status"))
			output.WriteString(helpText("resource", "CPU, memory and dataplane resources"))
			output.WriteString(helpText("running-config", "Running configuration"))
			output.WriteString(helpText("service", "SSH server, telnet server and SNMP agent"))
			output.WriteString(helpText("system", "System information, time, commits and event log"))
			output.WriteString(helpText("traffic", "Live interface traffic and errors"))
			output.WriteString(helpText("users", "CLI users, logged-in sessions and banned addresses"))
			output.WriteString(helpText("version", "Software versions"))
			output.WriteString(helpText("wireguard", "WireGuard keypairs and tunnels"))
			output.WriteString(vppHelp("show"))
			printWithPager(output.String())
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "wireguard" {
			var output strings.Builder
			output.WriteString(helpText("keypair", "One WireGuard keypair"))
			output.WriteString(helpText("keypairs", "All WireGuard keypairs"))
			output.WriteString(vppHelp("show", "wireguard"))
			printWithPager(output.String())
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "wireguard" && args[2] == "keypair" {
			for _, name := range wireguardKeypairNames() {
				helpRow(name, "WireGuard keypair")
			}
			helpRow("<name>", "Keypair name")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "wireguard" && args[2] == "keypair" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "wireguard" && args[2] == "keypairs" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "bgp" {
			helpRow("<cr>", "BGP session summary")
			helpRow("bmp", "BMP monitoring stations")
			helpRow("logging", "BGP session events")
			helpRow("neighbor", "Sessions of one neighbor address")
			helpRow("peer", "One BGP peer")
			helpRow("summary", "BGP session summary")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "peer" {
			peerNames := routingPeerNames()
			if len(peerNames) > 0 {
				for _, name := range peerNames {
					fmt.Printf("  %s\n", name)
				}
			} else {
				helpRow("<peer-name>", "BGP peer name")
			}
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "bgp" && args[2] == "peer" {
			helpRow("<cr>", "Peer status")
			helpRow("advertised-routes", "Routes advertised to this peer")
			helpRow("effective", "Final value and source of every peer setting")
			helpRow("received-routes", "Routes received from this peer (pre-policy with import table)")
			helpRow("rejected-routes", "Routes rejected by the import filter (needs keep-filtered)")
			helpRow("summary", "Detailed session information from BIRD")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "neighbor" {
			helpRow("<ip-address>", "Neighbor address")
			return
		}

		if len(args) >= 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "bmp" {
			switch len(args) {
			case 3:
				fmt.Println("  <cr>                                    All BMP stations")
				for _, station := range runningRoutingConfig().BMPStations() {
					fmt.Printf("  %-40sBMP station %s\n", station.Name, station.Options["address"])
				}
			case 4:
				fmt.Println("  <cr>                                    Station details")
			default:
				fmt.Printf("unknown input `%s?'\n", args[4])
			}
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "bgp" && args[2] == "neighbor" {
			helpRow("<cr>", "Neighbor status")
			helpRow("summary", "Detailed session information from BIRD")
			return
		}

		if len(args) >= 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "logging" {
			switch {
			case len(args) == 3:
				helpRow("<cr>", "The last 50 BGP events")
				helpRow("last", "The last N BGP events")
			case args[3] != "last":
				fmt.Printf("unknown input `%s?'\n", args[3])
			case len(args) == 4:
				helpRow("<1-1000000>", "Number of events")
			case len(args) == 5:
				helpRow("<cr>", "Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[5])
			}
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "summary" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "route" {
			fmt.Println("  <prefix>                                Show routes for specific network")
			fmt.Println("  all                                     Show all route attributes")
			fmt.Println("  community                               Show routes matching a BGP community")
			fmt.Println("  count                                   Show only route count")
			fmt.Println("  export                                  Show routes exported to protocol")
			fmt.Println("  filter                                  Filter routes by named filter")
			fmt.Println("  filtered                                Show filtered routes")
			fmt.Println("  for                                     Show route for specific destination")
			fmt.Println("  in                                      Show all prefixes covered by prefix")
			fmt.Println("  import                                  Show import table routes")
			fmt.Println("  noexport                                Show routes rejected by export filter")
			fmt.Println("  origin-as                               Show routes originated by a specific AS")
			fmt.Println("  preexport                               Show pre-export routes for protocol")
			fmt.Println("  primary                                 Show only primary/selected routes")
			fmt.Println("  protocol                                Show routes from specific protocol")
			fmt.Println("  rpki                                    Show routes by RPKI validation status")
			fmt.Println("  stats                                   Show route statistics")
			fmt.Println("  table                                   Select routing table")
			fmt.Println("  transit-as                              Show routes transiting a specific AS")
			fmt.Println("  where                                   Filter routes by condition")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "all" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "count" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "stats" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "filtered" {
			fmt.Println("  <cr>                                    Execute command")
			fmt.Println("  all                                     Show all route attributes")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "primary" {
			fmt.Println("  <cr>                                    Execute command")
			fmt.Println("  all                                     Show all route attributes")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "for" {
			fmt.Println("  <prefix|ip>                             Destination prefix or IP address")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "in" {
			fmt.Println("  <prefix>                                Network prefix")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "table" {
			fmt.Println("  <name>                                  Routing table name (e.g. master4, master6)")
			fmt.Println("  all                                     All routing tables")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "protocol" {
			fmt.Println("  <name>                                  Protocol name")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "export" {
			fmt.Println("  <protocol>                              Protocol name")
			fmt.Println("  table                                   Show export channel table")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "import" {
			fmt.Println("  table                                   Show import channel table")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "filter" {
			fmt.Println("  <name>                                  Filter name")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "where" {
			fmt.Println("  <condition>                             Filter condition")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "preexport" {
			fmt.Println("  <protocol>                              Protocol name")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "noexport" {
			fmt.Println("  <protocol>                              Protocol name")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "origin-as" {
			fmt.Println("  <asn>                                   Autonomous System Number (origin AS)")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "route" && args[2] == "origin-as" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "transit-as" {
			fmt.Println("  <asn>                                   Autonomous System Number (transit AS)")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "route" && args[2] == "transit-as" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "community" {
			fmt.Println("  <community>                             Standard (A:B) or Large (A:B:C) community value")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "route" && args[2] == "community" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "route" && args[2] == "rpki" {
			fmt.Println("  valid                                   Show routes with RPKI valid status")
			fmt.Println("  invalid                                 Show routes with RPKI invalid status")
			fmt.Println("  unknown                                 Show routes with RPKI unknown status")
			fmt.Println("  <prefix>                                Validate a specific prefix against ROA")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "route" && args[2] == "rpki" {
			if args[3] == "valid" || args[3] == "invalid" || args[3] == "unknown" {
				fmt.Println("  <cr>                                    Execute command")
			} else {
				fmt.Println("  <asn>                                   Origin AS number to validate against ROA")
			}
			return
		}

		if len(args) == 5 && args[0] == "show" && args[1] == "route" && args[2] == "rpki" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) >= 4 && args[0] == "show" && args[1] == "route" {
			fmt.Println("  <cr>                                    Execute command")
			fmt.Println("  all                                     Show all route attributes")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "protocols" {
			fmt.Println("  <cr>                                    Show routing protocol summary")
			fmt.Println("  all                                     Show routing protocol details")
			fmt.Println("  <protocol>                              Show specific protocol")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "protocols" && args[2] == "all" {
			fmt.Println("  <cr>                                    Show all protocol details")
			fmt.Println("  <protocol>                              Show specific protocol details")
			return
		}

		if len(args) == 2 && args[0] == "clear" && args[1] == "bgp" {
			helpRow("peer", "Refresh or reset one BGP peer")
			return
		}

		if len(args) == 3 && args[0] == "clear" && args[1] == "bgp" && args[2] == "peer" {
			peerNames := routingPeerNames()
			if len(peerNames) > 0 {
				for _, name := range peerNames {
					fmt.Printf("  %s\n", name)
				}
			} else {
				helpRow("<peer-name>", "BGP peer name")
			}
			return
		}

		if len(args) == 4 && args[0] == "clear" && args[1] == "bgp" && args[2] == "peer" {
			fmt.Println("  soft                                    Refresh routes without dropping the session")
			fmt.Println("  hard                                    Restart the BGP session (traffic impact)")
			return
		}

		if len(args) == 5 && args[0] == "clear" && args[1] == "bgp" && args[2] == "peer" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "system" {
			helpRow("<cr>", "System information")
			helpRow("commit", "Commit history")
			helpRow("logging", "Event log, CLI audit log and remote syslog hosts")
			helpRow("time", "Date, time, time zone and NTP")
			return
		}

		if len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "logging" {
			showLogViewHelp(args[3:])
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "system" && args[2] == "commit" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "system" && args[2] == "time" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "traffic" {
			switch {
			case len(args) == 2:
				helpRow("<cr>", "Live traffic of every interface")
				helpRow("interface", "Live traffic and errors of one interface")
			case args[2] != "interface":
				fmt.Printf("unknown input `%s?'\n", args[2])
			case len(args) == 3:
				for _, name := range trafficInterfaceNames() {
					helpRow(name, "Dataplane interface")
				}
			case len(args) == 4:
				helpRow("<cr>", "Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[4])
			}
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "compare" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "clock" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 1 && args[0] == "clear" {
			var output strings.Builder
			output.WriteString(helpText("<cr>", "Clear the screen"))
			if commandPermitted([]string{"clear", "bgp"}) {
				output.WriteString(helpText("bgp", "Refresh or reset BGP sessions"))
				output.WriteString(vppHelp("clear"))
			}
			printWithPager(output.String())
			return
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "running-config" {
			switch {
			case len(args) == 2:
				fmt.Println("  <cr>                                    Configured settings")
				fmt.Println("  all                                     Include settings left at their default")
				fmt.Println("  firewall                                Configured firewall")
				fmt.Println("  protocols                               Configured routing protocols")
				fmt.Println("  routing-options                         Configured routing options")
			case len(args) == 3 && (args[2] == "all" || args[2] == "routing-options" || args[2] == "firewall"):
				fmt.Println("  <cr>                                    Execute command")
			case len(args) == 3 && args[2] == "protocols":
				fmt.Println("  <cr>                                    Every configured routing protocol")
				fmt.Println("  bfd                                     BFD")
				fmt.Println("  bgp                                     BGP")
				fmt.Println("  ospf                                    OSPFv2")
				fmt.Println("  ospfv3                                  OSPFv3")
			case len(args) == 4 && args[2] == "protocols" && routingShowProtocol(args[3]):
				fmt.Println("  <cr>                                    Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "firewall" {
			showFirewallHelp(args[2:])
			return
		}

		if len(args) >= 2 && args[0] == "show" && (args[1] == "ospf" || args[1] == "ospfv3") {
			showOSPFHelp(args[2:])
			return
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "bfd" {
			switch {
			case len(args) == 2:
				fmt.Println("  <cr>                                    BFD summary and sessions")
				fmt.Println("  sessions                                BFD summary and sessions")
			case len(args) == 3 && args[2] == "sessions":
				fmt.Println("  <cr>                                    Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "service" {
			switch {
			case len(args) == 2:
				helpRow("<cr>", "SSH server, telnet server and SNMP agent")
				helpRow("snmp", "SNMP agent status")
				helpRow("ssh", "SSH server settings and status")
				helpRow("telnet", "Telnet server settings and status")
			case len(args) == 3 && (args[2] == "ssh" || args[2] == "telnet"):
				helpRow("<cr>", "Execute command")
			case len(args) == 3 && args[2] == "snmp":
				helpRow("<cr>", "Agent status")
				helpRow("statistics", "SNMP request counters")
			case len(args) == 4 && args[2] == "snmp" && args[3] == "statistics":
				helpRow("<cr>", "Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "chassis" {
			switch {
			case len(args) == 2:
				helpRow("environment", "Temperatures, fans and power supplies")
				helpRow("hardware", "System, CPU, memory, disks and network cards")
			case len(args) == 3 && (args[2] == "environment" || args[2] == "hardware"):
				helpRow("<cr>", "Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) == 2 && args[0] == "show" && (args[1] == "users" || args[1] == "backups" || args[1] == "resource" || args[1] == "version") {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 1 && args[0] == "commit" {
			helpRow("<cr>", "Commit the candidate configuration")
			helpRow("check", "Validate the candidate without committing")
			helpRow("comment", "Commit with a comment")
			helpRow("confirmed", "Roll back unless confirmed within N minutes")
			return
		}

		if len(args) >= 2 && args[0] == "commit" && args[1] == "confirmed" {
			switch len(args) {
			case 2:
				helpRow("<1-60>", "Minutes to wait for the confirming commit")
			case 3:
				helpRow("<cr>", "Commit with automatic rollback")
			default:
				fmt.Printf("unknown input `%s?'\n", args[3])
			}
			return
		}

		if len(args) == 2 && args[0] == "commit" && args[1] == "check" {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) >= 2 && args[0] == "commit" && args[1] == "comment" {
			if len(args) == 2 {
				helpRow("<comment>", "Text, in double quotes when it contains spaces")
			} else {
				helpRow("<cr>", "Commit with this comment")
			}
			return
		}

		if len(args) >= 2 && args[0] == "delete" && args[1] == "hostname" {
			if len(args) > 2 {
				fmt.Printf("unknown input `%s?'\n", args[2])
				return
			}
			fmt.Printf("  <cr>                                    Reset hostname to default (%s)\n", defaultHostname)
			return
		}

		if len(args) >= 2 && args[0] == "delete" && args[1] == "system" {
			showSystemDeleteHelp(args[2:])
			return
		}

		if len(args) == 1 && args[0] == "delete" {
			var output strings.Builder
			output.WriteString(helpText("firewall", "Control plane terms, filters, interfaces and prefix lists"))
			output.WriteString(helpText("hostname", "Reset the hostname to its default"))
			output.WriteString(helpText("protocols", "Routing protocols (BGP, OSPF, OSPFv3, BFD)"))
			output.WriteString(helpText("routing-options", "Routing options shared by all protocols"))
			output.WriteString(helpText("service", "SSH server, telnet server and SNMP agent settings"))
			output.WriteString(helpText("system", "Time, name servers, logging and users"))
			output.WriteString(helpText("wireguard", "WireGuard keypair"))
			output.WriteString(vppHelp("delete"))
			printWithPager(output.String())
			return
		}

		if len(args) == 2 && args[0] == "delete" && args[1] == "wireguard" {
			fmt.Println("  keypair                                 Delete WireGuard keypair")
			return
		}

		if len(args) == 3 && args[0] == "delete" && args[1] == "wireguard" && args[2] == "keypair" {
			for _, name := range wireguardKeypairNames() {
				helpRow(name, "WireGuard keypair")
			}
			helpRow("<name>", "Name of keypair to delete")
			return
		}

		if len(args) == 4 && args[0] == "delete" && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("  <cr>                                    Delete the specified keypair")
			return
		}

		if len(args) >= 2 && args[0] == "delete" && args[1] == "service" {
			switch {
			case len(args) == 2:
				helpRow("snmp", "SNMP agent settings")
				helpRow("ssh", "SSH server settings")
				helpRow("telnet", "Disable the telnet server or reset one of its settings")
			case args[2] == "telnet":
				showTelnetDeleteHelp(args[3:])
			case args[2] == "ssh" && len(args) == 3:
				helpRow("listen-address", "Listen on every address again, or drop one address")
				helpRow("password-auth", "Reset password authentication to its default (enable)")
				helpRow("port", "Reset the port to its default (22)")
				helpRow("rate-limit", fmt.Sprintf("Reset the rate limit to its default (%d)", security.DefaultSSHRateLimit))
				helpRow("root-login", "Reset root login to its default (disable)")
			case args[2] == "ssh" && len(args) == 4 && args[3] == "listen-address":
				helpRow("<cr>", "Listen on every address")
				helpRow("<ip-address>", "The address to drop")
			case args[2] == "ssh" && (len(args) == 4 || len(args) == 5 && args[3] == "listen-address"):
				helpRow("<cr>", "Delete configuration")
			case args[2] == "snmp" && len(args) == 3:
				helpRow("<cr>", "Disable the SNMP agent and remove its settings")
				helpRow("community", "Remove the community, which disables the agent")
				helpRow("contact", "Remove the system contact")
				helpRow("location", "Remove the system location")
			case args[2] == "snmp" && len(args) == 4:
				helpRow("<cr>", "Delete configuration")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) >= 1 && args[0] == "backup" {
			switch {
			case len(args) == 1:
				helpRow("export", "Save the configuration to a .tar.gz archive")
				helpRow("import", "Restore the configuration from a .tar.gz archive")
			case args[1] != "export" && args[1] != "import":
				fmt.Printf("unknown input `%s?'\n", args[1])
			case len(args) == 2:
				helpRow("<name>", "Archive name")
			case len(args) == 3:
				helpRow("<cr>", "Use "+backupDir)
				helpRow("path", "Another directory")
			case len(args) == 4 && args[3] == "path":
				helpRow("<directory>", "Absolute path of the directory")
			case len(args) == 5 && args[3] == "path":
				helpRow("<cr>", "Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) == 1 && args[0] == "rollback" {
			helpRow("<cr>", "Discard uncommitted changes (same as rollback 0)")
			for index := 0; index < maxRollbacks; index++ {
				point := fmt.Sprintf("%s/%d", rollbackDir, index)
				info, err := os.Stat(point)
				if err != nil {
					continue
				}
				description := info.ModTime().In(systemZone()).Format("2006-01-02 15:04:05 MST") + " by " + commitUser(point)
				if comment, err := os.ReadFile(point + ".comment"); err == nil && strings.TrimSpace(string(comment)) != "" {
					description += ", " + strings.TrimSpace(string(comment))
				}
				helpRow(strconv.Itoa(index), description)
			}
			return
		}

		if len(args) == 1 && args[0] == "system" {
			helpRow("install", "Install FloofOS to permanent storage")
			helpRow("reboot", "Reboot the router")
			return
		}

		if len(args) == 2 && args[0] == "system" && (args[1] == "reboot" || args[1] == "install") {
			helpRow("<cr>", "Execute command")
			return
		}

		if len(args) == 1 && args[0] == "create" {
			var output strings.Builder
			output.WriteString(helpText("wireguard", "WireGuard keypair"))
			output.WriteString(vppHelp("create"))
			printWithPager(output.String())
			return
		}

		if len(args) >= 2 && args[0] == "create" && args[1] == "wireguard" {
			switch {
			case len(args) == 2:
				helpRow("keypair", "Generate a WireGuard keypair")
			case args[2] != "keypair":
				fmt.Printf("unknown input `%s?'\n", args[2])
			case len(args) == 3:
				helpRow("<cr>", "Generate a keypair with an automatic name")
				helpRow("name", "Keypair name")
			case len(args) == 4 && args[3] == "name":
				helpRow("<name>", "Keypair name")
			case len(args) == 5 && args[3] == "name":
				helpRow("<cr>", "Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) == 1 && args[0] == "traceroute" {
			showTracerouteHelp()
			return
		}

		if len(args) >= 1 && args[0] == "ping" {
			showPingHelp(args)
			return
		}

		if len(args) >= 1 && args[0] == "system" {
			if len(args) == 1 {
				fmt.Println("  install                                 Install FloofOS to permanent storage")
				return
			}
			if len(args) == 2 && args[1] == "install" {
				fmt.Println("  <cr>                                    Install FloofOS to disk")
				return
			}
		}

		if len(args) == 1 && args[0] == "configure" {
			fmt.Println("  <cr>                                    Enter configuration mode")
			return
		}

		if len(args) == 1 && args[0] == "exit" {
			fmt.Println("  <cr>                                    Exit current mode")
			return
		}

		if len(args) == 1 && args[0] == "end" {
			fmt.Println("  <cr>                                    Exit configuration mode")
			return
		}

		if len(args) == 1 && args[0] == "quit" {
			fmt.Println("  <cr>                                    Exit FloofOS CLI")
			return
		}

		if len(args) == 1 && args[0] == "help" {
			fmt.Println("  <cr>                                    Display help")
			return
		}

		if len(args) == 5 && args[0] == "show" && args[1] == "bgp" && (args[2] == "peer" || args[2] == "neighbor") {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

	}

	if baseCmd == "" {
		var output strings.Builder
		if currentMode == OperationalMode {
			for _, entry := range [][2]string{
				{"clear", "Clear BGP sessions, counters or the screen"},
				{"configure", "Enter configuration mode"},
				{"exit", "Log out of the CLI"},
				{"help", "Display this text"},
				{"ping", "Ping a host"},
				{"show", "Show system, routing and dataplane information"},
				{"start", "Start a Linux shell"},
				{"system", "Reboot or install the system"},
				{"traceroute", "Trace the route to a host"},
			} {
				if entry[0] == "clear" && !commandPermitted([]string{"clear", "bgp"}) {
					entry[1] = "Clear the screen"
				}
				if verbPermitted(entry[0]) {
					output.WriteString(helpText(entry[0], entry[1]))
				}
			}
		} else {
			output.WriteString(helpText("backup", "Export or import a configuration archive"))
			output.WriteString(helpText("commit", "Commit the candidate configuration"))
			output.WriteString(helpText("create", "Create WireGuard keypairs"))
			output.WriteString(helpText("delete", "Delete configuration"))
			output.WriteString(helpText("exit", "Leave configuration mode"))
			output.WriteString(helpText("ping", "Ping a host"))
			output.WriteString(helpText("rollback", "Load an earlier configuration"))
			output.WriteString(helpText("set", "Set configuration"))
			output.WriteString(helpText("show", "Show configuration and status"))
			output.WriteString(helpText("system", "Reboot or install the system"))
			output.WriteString(helpText("traceroute", "Trace the route to a host"))
			output.WriteString(vppHelp())
		}
		printWithPager(output.String())
		return
	}

	args := strings.Fields(baseCmd)

	if len(args) > 0 && args[0] == "traceroute" {
		showTracerouteHelp()
		return
	}

	if len(args) > 0 && args[0] == "ping" {
		showPingHelp(args)
		return
	}

	if isFloofOSHelpTopic(args) {
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		return
	}

	args = append(args, "?")

	vppCmd := exec.Command("vppctl", args...)
	if output, err := vppCmd.CombinedOutput(); err == nil && len(output) > 0 {
		printWithPager(string(output))
		return
	}

	birdArgs := []string{"netns", "exec", "dataplane", "birdc"}
	birdArgs = append(birdArgs, args...)
	birdCmd := exec.Command("ip", birdArgs...)
	if output, err := birdCmd.CombinedOutput(); err == nil && len(output) > 0 {
		cleaned := cleanBIRDOutput(string(output))
		printWithPager(cleaned)
		return
	}

	fmt.Printf("No help available for: %s\n", baseCmd)
}

func listTimezones() []string {
	if output, err := exec.Command("timedatectl", "list-timezones").Output(); err == nil {
		var zones []string
		for _, line := range strings.Split(string(output), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				zones = append(zones, line)
			}
		}
		if len(zones) > 0 {
			return zones
		}
	}

	root := "/usr/share/zoneinfo"
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}

	var zones []string
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		name := strings.TrimPrefix(path, root+"/")
		if name == "" || strings.Contains(name, ".") {
			return nil
		}
		if strings.HasPrefix(name, "posix/") || strings.HasPrefix(name, "right/") {
			return nil
		}
		switch name {
		case "localtime", "Factory", "posixrules", "leapseconds":
			return nil
		}
		if name[0] < 'A' || name[0] > 'Z' {
			return nil
		}
		zones = append(zones, name)
		return nil
	})
	sort.Strings(zones)
	return zones
}

func timezoneCompletions(prefix string) []string {
	lower := strings.ToLower(prefix)
	seen := make(map[string]bool)
	var out []string
	for _, zone := range listTimezones() {
		if !strings.HasPrefix(strings.ToLower(zone), lower) {
			continue
		}
		candidate := zone
		if idx := strings.Index(zone[len(prefix):], "/"); idx >= 0 {
			candidate = zone[:len(prefix)+idx+1]
		}
		if !seen[candidate] {
			seen[candidate] = true
			out = append(out, candidate)
		}
	}
	sort.Strings(out)
	return out
}

func utcOffsetOf(zone string) string {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return ""
	}
	return "UTC" + time.Now().In(loc).Format("-07:00")
}

func timezoneHelp(prefix string) string {
	lower := strings.ToLower(prefix)

	var out strings.Builder
	for _, zone := range listTimezones() {
		if lower != "" && !strings.HasPrefix(strings.ToLower(zone), lower) {
			continue
		}
		out.WriteString(fmt.Sprintf("  %-38s  %s\n", zone, utcOffsetOf(zone)))
	}
	return out.String()
}

func isValidTimezone(zone string) bool {
	if zone == "" || strings.Contains(zone, "..") {
		return false
	}
	info, err := os.Stat("/usr/share/zoneinfo/" + zone)
	return err == nil && !info.IsDir()
}

func detectNTPService() string {
	for _, unit := range []string{"chrony-dataplane", "chrony", "chronyd", "systemd-timesyncd", "ntpsec", "ntp"} {
		output, err := exec.Command("systemctl", "list-unit-files", unit+".service", "--no-legend").Output()
		if err != nil {
			continue
		}

		line := strings.TrimSpace(string(output))
		if line == "" {
			continue
		}

		if fields := strings.Fields(line); len(fields) >= 2 && fields[1] == "masked" {
			continue
		}

		return unit
	}

	return ""
}

func isServiceActive(unit string) bool {
	if unit == "" {
		return false
	}
	output, _ := exec.Command("systemctl", "is-active", unit).Output()
	return strings.TrimSpace(string(output)) == "active"
}

func isFloofOSHelpTopic(args []string) bool {
	if len(args) < 2 {
		return false
	}

	switch args[0] {
	case "backup", "rollback", "commit":
		return true
	case "set", "show", "delete", "create", "clear":
		switch args[1] {
		case "all", "backups", "bgp", "chassis", "hostname", "resource", "running-config",
			"firewall", "service", "system", "traffic", "user", "users", "wireguard",
			"protocols", "routing-options", "ospf", "ospfv3", "bfd":
			return true
		}
	}
	return false
}

func handleSystemCommands(line string, l *liner.State) {
	args := strings.Fields(line)
	if len(args) == 0 {
		return
	}

	if len(args) >= 2 && args[0] == "system" && args[1] == "reboot" {
		rebootSystem(func() (string, error) { return l.Prompt("") })
		return
	}

	if !handleSystemConfigCommands(args) {
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

var rebootCommands = [][]string{{"systemctl", "reboot"}, {"reboot"}}

func rebootSystem(answer func() (string, error)) {
	if count := pendingChangeCount(); count > 0 {
		fmt.Printf("warning: %d uncommitted %s, commit before the reboot to keep %s\n", count, plural(count, "change", "changes"), plural(count, "it", "them"))
		fmt.Print("Reboot anyway? (Y/N): ")
	} else {
		fmt.Print("Reboot system? (Y/N): ")
	}

	response, err := answer()
	response = strings.ToUpper(strings.TrimSpace(response))
	if err != nil || response != "Y" && response != "YES" {
		fmt.Println("Reboot cancelled")
		return
	}

	auditLogInfo("System reboot initiated")
	logEvent(facilityUser, severityNotice, "SYSTEM_REBOOT", "reboot requested by user %s %s", eventUser(), sessionLabel())
	fmt.Println("Rebooting...")
	for _, command := range rebootCommands {
		output, err := exec.Command(command[0], command[1:]...).CombinedOutput()
		if err == nil {
			return
		}
		fmt.Printf("error: %s failed: %v\n", strings.Join(command, " "), err)
		if trimmed := strings.TrimSpace(string(output)); trimmed != "" {
			fmt.Println("  " + trimmed)
		}
	}
	auditLogError("System reboot failed")
}

func handleSystemCommandsInstantHelp(line string) {
	args := strings.Fields(line)
	if len(args) == 0 {
		return
	}

	if !handleSystemConfigCommands(args) {
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func handleSystemConfigCommands(args []string) bool {
	if len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "time" {
		if len(args) > 3 {
			return false
		}
		showSystemTime()
		return true
	}

	if len(args) >= 4 && args[0] == "set" && args[1] == "system" && args[2] == "time-zone" {
		return setSystemTimezone(args[3:])
	}

	if len(args) >= 4 && args[0] == "set" && args[1] == "system" && args[2] == "ntp" && args[3] == "server" {
		return setNTPServer(args[4:])
	}

	if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "name-server" {
		return setNameServer(args[3:])
	}

	if len(args) >= 4 && args[0] == "set" && args[1] == "system" && args[2] == "clock" {
		return setSystemClock(args[3:])
	}

	if len(args) >= 4 && args[0] == "set" && args[1] == "system" && args[2] == "logging" {
		return setSystemLogging(args[3:])
	}

	if len(args) >= 5 && args[0] == "set" && args[1] == "system" && args[2] == "login" {
		return setSystemLogin(args[3:])
	}

	return false
}

func setSystemTimezone(args []string) bool {
	if len(args) != 1 {
		return false
	}

	timezone := args[0]
	if !isValidTimezone(timezone) {
		fmt.Printf("error: unknown timezone '%s'\n", timezone)
		fmt.Println("Type 'set system time-zone ?' for the list of supported timezones")
		return true
	}

	if output, err := exec.Command("timedatectl", "set-timezone", timezone).CombinedOutput(); err != nil {
		os.Remove("/etc/localtime")
		if linkErr := exec.Command("ln", "-sf", "/usr/share/zoneinfo/"+timezone, "/etc/localtime").Run(); linkErr != nil {
			fmt.Printf("error: failed to set timezone: %v\n", linkErr)
			if len(output) > 0 {
				fmt.Print(string(output))
			}
			return true
		}
		os.WriteFile("/etc/timezone", []byte(timezone+"\n"), 0644)
	}

	fmt.Printf("Timezone set to %s\n", timezone)
	hasUnsavedChanges = true
	auditLogConfig(fmt.Sprintf("Set timezone to %s", timezone))
	return true
}

var chronyConfigFiles = []string{"/etc/chrony/chrony.conf", "/etc/chrony.conf"}

func chronyConfigPath() string {
	for _, path := range chronyConfigFiles {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return chronyConfigFiles[0]
}

func setNTPServer(args []string) bool {
	if len(args) != 1 {
		return false
	}

	server := args[0]
	service := detectNTPService()
	if service == "" {
		fmt.Println("error: no NTP daemon is installed on this system")
		fmt.Println("Install chrony to enable time synchronization")
		return true
	}
	if service == "systemd-timesyncd" {
		fmt.Println("error: systemd-timesyncd does not support per-server configuration from the CLI")
		fmt.Println("Install chrony to manage NTP servers")
		return true
	}

	confPath := chronyConfigPath()
	content := "driftfile /var/lib/chrony/chrony.drift\nmakestep 1.0 3\nrtcsync\n"
	if data, err := os.ReadFile(confPath); err == nil {
		content = string(data)
	} else {
		os.MkdirAll(filepath.Dir(confPath), 0755)
	}

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "server" || fields[0] == "pool") && fields[1] == server {
			fmt.Printf("NTP server %s is already configured\n", server)
			return true
		}
	}

	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += fmt.Sprintf("server %s iburst\n", server)

	if err := os.WriteFile(confPath, []byte(content), 0644); err != nil {
		fmt.Printf("error: failed to write %s: %v\n", confPath, err)
		return true
	}

	exec.Command("timedatectl", "set-ntp", "true").Run()

	if output, err := exec.Command("systemctl", "restart", service).CombinedOutput(); err != nil {
		fmt.Printf("error: failed to restart %s\n", service)
		if trimmed := strings.TrimSpace(string(output)); trimmed != "" {
			fmt.Println(trimmed)
		}
		return true
	}

	fmt.Printf("NTP server %s added\n", server)
	hasUnsavedChanges = true
	auditLogConfig(fmt.Sprintf("Added NTP server %s", server))
	return true
}

func ntpServers() []string {
	data, err := os.ReadFile(chronyConfigPath())
	if err != nil {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && (fields[0] == "server" || fields[0] == "pool") {
			servers = append(servers, fields[1])
		}
	}
	return servers
}

func deleteNTPServer(args []string) bool {
	if len(args) > 2 || len(args) >= 1 && args[0] != "server" {
		return false
	}

	confPath := chronyConfigPath()
	data, err := os.ReadFile(confPath)
	if err != nil {
		return true
	}

	var kept []string
	removed := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "server" || fields[0] == "pool") && (len(args) < 2 || fields[1] == args[1]) {
			removed = true
			continue
		}
		kept = append(kept, line)
	}
	if !removed {
		return true
	}

	if err := os.WriteFile(confPath, []byte(strings.Join(kept, "\n")), 0644); err != nil {
		fmt.Printf("error: could not write %s: %v\n", confPath, err)
		return true
	}
	if service := detectNTPService(); service != "" {
		exec.Command("systemctl", "restart", service).Run()
	}
	auditLogConfig("Removed NTP server " + strings.Join(args[1:], " "))
	return true
}

func setSystemClock(args []string) bool {
	if len(args) != 2 {
		return false
	}

	datetime := strings.Join(args, " ")
	if _, err := time.Parse("2006-01-02 15:04:05", datetime); err != nil {
		fmt.Printf("error: invalid time '%s'\n", datetime)
		fmt.Println("Format: YYYY-MM-DD HH:MM:SS")
		return true
	}

	output, err := exec.Command("timedatectl", "set-time", datetime).CombinedOutput()
	if err != nil {
		if dateErr := exec.Command("date", "-s", datetime).Run(); dateErr != nil {
			fmt.Printf("error: failed to set system clock: %v\n", err)
			if trimmed := strings.TrimSpace(string(output)); trimmed != "" {
				fmt.Println(trimmed)
			}
			return true
		}
	}

	fmt.Printf("System clock set to %s\n", datetime)
	if servers := ntpServers(); len(servers) > 0 && isServiceActive(detectNTPService()) {
		fmt.Printf("warning: NTP is active (%s) and moves the clock back to NTP time,\n", strings.Join(servers, ", "))
		fmt.Println("         run 'delete system ntp' and commit first to keep a manual time")
	}
	auditLogConfig(fmt.Sprintf("Set system clock to %s", datetime))
	return true
}

var resolvConfFile = "/etc/resolv.conf"

func nameServers() []string {
	data, err := os.ReadFile(resolvConfFile)
	if err != nil {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}
	return servers
}

func writeNameServers(servers []string) error {
	var kept []string
	if data, err := os.ReadFile(resolvConfFile); err == nil {
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			if fields := strings.Fields(line); len(fields) >= 1 && fields[0] == "nameserver" || strings.TrimSpace(line) == "" {
				continue
			}
			kept = append(kept, line)
		}
	}
	for _, server := range servers {
		kept = append(kept, "nameserver "+server)
	}
	content := strings.Join(kept, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(resolvConfFile, []byte(content), 0644)
}

func setNameServer(args []string) bool {
	if len(args) != 1 {
		return false
	}
	address, err := netip.ParseAddr(args[0])
	if err != nil || address.Zone() != "" {
		fmt.Printf("error: invalid name server '%s' (expected an IPv4 or IPv6 address)\n", args[0])
		return true
	}

	servers := nameServers()
	for _, server := range servers {
		if server == address.String() {
			return true
		}
	}
	if err := writeNameServers(append(servers, address.String())); err != nil {
		fmt.Printf("error: could not update %s: %v\n", resolvConfFile, err)
		return true
	}
	auditLogConfig(fmt.Sprintf("Added name server %s", address))
	return true
}

func deleteNameServer(args []string) bool {
	if len(args) > 1 {
		return false
	}
	var kept []string
	for _, server := range nameServers() {
		if len(args) == 1 && server != args[0] {
			kept = append(kept, server)
		}
	}
	if err := writeNameServers(kept); err != nil {
		fmt.Printf("error: could not update %s: %v\n", resolvConfFile, err)
		return true
	}
	auditLogConfig("Removed name server " + strings.Join(args, " "))
	return true
}

func interruptedByUser(err error) bool {
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGINT
}

func executeVPP(args []string) {
	if len(args) > 0 && (args[0] == "ping" || args[0] == "monitor") {
		cmd := exec.Command("vppctl", args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		if interruptedByUser(err) {
			fmt.Println()
		} else if err != nil {
			fmt.Printf("Error executing VPP command: %v\n", err)
		}
		return
	}

	cmd := exec.Command("vppctl", args...)
	output, err := cmd.CombinedOutput()

	if vppOutputIsError(string(output)) {
		lastCommandFailed = true
	}

	if len(output) > 0 {
		printWithPager(string(output))
	}

	if err != nil {
		lastCommandFailed = true
		if interruptedByUser(err) {
			fmt.Println()
		} else if len(output) == 0 {
			fmt.Printf("Error executing VPP command: %v\n", err)
		}
	}
}

func executeBIRD(args []string) {
	cmdArgs := []string{"netns", "exec", "dataplane", "birdc"}
	cmdArgs = append(cmdArgs, args...)

	cmd := exec.Command("ip", cmdArgs...)
	output, err := cmd.CombinedOutput()

	if birdOutputIsError(string(output)) {
		lastCommandFailed = true
	}

	if len(output) > 0 {
		cleaned := cleanBIRDOutput(string(output))
		if len(args) >= 2 && args[0] == "show" && args[1] == "protocols" {
			cleaned = alignProtocolTable(cleaned)
		}
		printWithPager(cleaned)
	}

	if err != nil {
		lastCommandFailed = true
		if interruptedByUser(err) {
			fmt.Println()
		} else if len(output) == 0 {
			fmt.Printf("Error executing BIRD command: %v\n", err)
		}
	}
}

var clockPattern = regexp.MustCompile(`^\d{2}:\d{2}(:\d{2})?(\.\d+)?$`)

func alignProtocolTable(output string) string {
	lines := strings.Split(output, "\n")
	rows := map[int][]string{}
	var table [][]string
	header := false
	for index, line := range lines {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 5 && fields[0] == "Name" && fields[1] == "Proto":
			header = true
			rows[index] = []string{"Name", "Proto", "Table", "State", "Since", "Info"}
		case header && len(fields) >= 5 && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t"):
			since, rest := fields[4], fields[5:]
			if len(rest) > 0 && clockPattern.MatchString(rest[0]) {
				since, rest = since+" "+rest[0], rest[1:]
			}
			rows[index] = []string{fields[0], fields[1], fields[2], fields[3], since, strings.Join(rest, " ")}
		default:
			continue
		}
		table = append(table, rows[index])
	}
	if len(table) == 0 {
		return output
	}
	aligned := strings.Split(strings.TrimSuffix(formatColumns(table), "\n"), "\n")
	position := 0
	for index := range lines {
		if _, found := rows[index]; found {
			lines[index] = aligned[position]
			position++
		}
	}
	return strings.Join(lines, "\n")
}

func executeFloofOS(line string) {
	args := strings.Fields(line)
	if len(args) == 0 {
		return
	}

	switch args[0] {
	case "commit":
		if followExternalCommits() && !(len(args) >= 2 && args[1] == "check") {
			fmt.Println("error: commit stopped, review 'show compare' and commit again")
			lastCommandFailed = true
			return
		}
		if len(args) >= 2 && args[1] == "check" {
			commitCheck()
			return
		}

		confirmMinutes := 0
		if len(args) >= 2 && args[1] == "confirmed" {
			if len(args) < 3 {
				fmt.Println("Usage: commit confirmed <1-60>")
				return
			}

			minutes, convErr := strconv.Atoi(args[2])
			if convErr != nil || minutes < 1 || minutes > 60 {
				fmt.Println("error: confirmation timeout must be between 1 and 60 minutes")
				return
			}

			confirmMinutes = minutes
		}

		var commitComment string
		if tokens := config.Tokenize(line); len(tokens) >= 3 && tokens[1] == "comment" {
			if len(tokens) > 3 {
				fmt.Printf("unknown input `%s?'\n", tokens[3])
				fmt.Println("put a comment with spaces in double quotes")
				return
			}
			commitComment = strings.Trim(tokens[2], "\"")
		}

		commitSucceeded := false
		if confirmMinutes > 0 {
			if scheduleErr := scheduleCommitConfirm(confirmMinutes); scheduleErr != nil {
				fmt.Printf("error: could not schedule the rollback timer: %v\n", scheduleErr)
				fmt.Println("Nothing was applied")
				return
			}

			defer func() {
				if !commitSucceeded {
					cancelCommitConfirm()
				}
			}()
		}

		var changes []config.Change
		if configSession.Open() {
			changes = configSession.Changes()
		}

		if configSession.Open() && !applyCandidate() {
			return
		}

		syncLogging()
		syncLoginAccounts()

		firewallStatements := configSession.Candidate()
		if !configSession.Open() {
			firewallStatements = renderRunningConfig()
		}
		if !applyFirewall(firewallStatements) {
			return
		}

		warnAbsentInterfaceConfig()

		loadPendingVPPRestore()
		if vppRestorePending() {
			fmt.Println("note: the interface configuration loaded by rollback or backup import is kept for the next reboot,")
			fmt.Println("      interface changes made before that reboot are not saved")
		} else {
			writeCmd := exec.Command("bash", "-c", "/etc/vppcfg/.venv/bin/vppcfg dump -o /etc/vpp/dataplane.yaml")
			writeOutput, writeErr := writeCmd.CombinedOutput()
			if writeErr != nil {
				fmt.Printf("error: vppcfg dump failed: %v\n", writeErr)
				if len(writeOutput) > 0 {
					fmt.Print(string(writeOutput))
				}
				return
			}
		}
		if err := stripVppcfgACLs(); err != nil {
			fmt.Printf("error: cannot read %s: %v\n", vppcfgDumpFile, err)
			return
		}

		fmt.Println("Validating configuration...")
		checkCmd := exec.Command("bash", "-c", "/etc/vppcfg/.venv/bin/vppcfg check -c /etc/vpp/dataplane.yaml")
		checkOutput, checkErr := checkCmd.CombinedOutput()
		if checkErr != nil {
			fmt.Printf("error: configuration validation failed:\n")
			if len(checkOutput) > 0 {
				fmt.Print(string(checkOutput))
			}
			return
		}

		commitCmd := exec.Command("bash", "-c", "/etc/vppcfg/.venv/bin/vppcfg plan --novpp -c /etc/vpp/dataplane.yaml -o /etc/vpp/config/vppcfg.vpp")
		commitOutput, commitErr := commitCmd.CombinedOutput()
		if commitErr != nil {
			fmt.Printf("error: vppcfg plan failed:\n")
			if len(commitOutput) > 0 {
				fmt.Print(string(commitOutput))
			}
			return
		}
		if info, err := os.Stat(vppcfgConfigFile); err == nil && info.Size() == 0 {
			os.WriteFile(vppcfgConfigFile, []byte("comment { vppcfg: no interface configuration }\n"), 0644)
		}
		raiseLoopbacks(changes)

		for _, command := range pendingVPPCommands() {
			changes = append(changes, config.Change{Kind: config.ChangeAdded, New: command})
		}
		notes, tailErr := saveTailCommands()
		for _, note := range notes {
			fmt.Println(note)
		}
		if tailErr != nil {
			fmt.Printf("warning: could not save %s: %v\n", tailVppFile, tailErr)
		}

		createAutoBackup(commitComment)
		sessionGeneration = commitGeneration()

		hasUnsavedChanges = false
		resetHelpCache()
		if configSession.Open() {
			configSession.Committed(renderRunningConfig())
		}

		commitSucceeded = true
		auditLogCommit("Configuration committed")
		logCommit(changes, commitComment, confirmMinutes)

		if confirmMinutes > 0 {
			fmt.Printf("commit complete, confirmation required within %d %s\n", confirmMinutes, plural(confirmMinutes, "minute", "minutes"))
			fmt.Println("run 'commit' to confirm, otherwise the previous configuration is restored")
			return
		}

		if cancelCommitConfirm() {
			logEvent(facilityUser, severityNotice, "COMMIT_CONFIRMED", "user %s confirmed the commit", eventUser())
			fmt.Println("commit confirmed")
		}

		fmt.Println("commit complete")

	case "backup":
		if len(args) < 2 {
			fmt.Println("Usage: backup <export|import> <name> [path <path>]")
			return
		}

		subCmd := args[1]
		switch subCmd {
		case "export":
			if len(args) < 3 {
				fmt.Println("Usage: backup export <name> [path <path>]")
				return
			}
			name := args[2]
			exportPath := backupDir
			if len(args) >= 5 && args[3] == "path" {
				exportPath = args[4]
			}
			backupExport(name, exportPath)

		case "import":
			if len(args) < 3 {
				fmt.Println("Usage: backup import <name> [path <path>]")
				fmt.Println("Type 'show backups' for available backups")
				return
			}
			name := args[2]
			importPath := ""
			if len(args) >= 5 && args[3] == "path" {
				importPath = args[4]
			}
			backupImport(name, importPath)

		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
		}

	case "rollback":
		if len(args) == 1 || (len(args) == 2 && args[1] == "0") {
			pendingVPPRestore = ""
			if configSession.Open() {
				configSession.Discard()
				hasUnsavedChanges = len(pendingVPPChanges) > 0
			}
			fmt.Println("candidate configuration discarded")
			if count := len(pendingVPPCommands()); count > 0 {
				fmt.Printf("note: %d VPP %s already ran and %s active, commit saves %s to %s\n", count, plural(count, "command", "commands"), plural(count, "stays", "stay"), plural(count, "it", "them"), tailVppFile)
			}
			return
		}

		if args[1] == "?" {
			showRollbackHelp()
			return
		}

		var rollbackNum int
		_, err := fmt.Sscanf(args[1], "%d", &rollbackNum)
		if err != nil || rollbackNum < 0 || rollbackNum > 49 {
			fmt.Println("error: invalid rollback number (use 0-49)")
			fmt.Println("Type 'rollback ?' for help")
			return
		}

		restoreRollback(rollbackNum)

	case "set":
		if len(args) < 2 {
			fmt.Println("Usage: set <parameter> <value>")
			return
		}
		if args[1] == "hostname" {
			if len(args) != 3 {
				fmt.Println("Usage: set hostname <hostname>")
				return
			}
			setHostname(args[2])
			hasUnsavedChanges = true
		} else if args[1] == "service" {
			handleServiceSetCommands(args[2:])
		} else {
			fmt.Printf("unknown input `%s?'\n", args[1])
		}

	case "create":
		switch {
		case len(args) == 3 && args[1] == "wireguard" && args[2] == "keypair":
			createWireguardKeypair("")
		case len(args) == 5 && args[1] == "wireguard" && args[2] == "keypair" && args[3] == "name":
			createWireguardKeypair(args[4])
		case len(args) == 4 && args[1] == "wireguard" && args[2] == "keypair" && args[3] == "name":
			fmt.Println("error: missing keypair name")
		case len(args) > 3 && args[1] == "wireguard" && args[2] == "keypair":
			fmt.Printf("unknown input `%s?'\n", args[3])
		default:
			fmt.Println("Usage: create wireguard keypair [name <name>]")
		}

	case "show":
		if len(args) == 1 {
			showConfiguration()
		} else if len(args) == 2 && args[1] == "running-config" {
			showConfiguration()
		} else if len(args) == 3 && args[1] == "running-config" && args[2] == "all" {
			showFullConfiguration()
		} else if len(args) == 2 && (args[1] == "backups" || args[1] == "backup") {
			showAllBackups()
		} else if len(args) >= 3 && args[1] == "system" && args[2] == "logging" {
			showSystemLogging(args[3:])
		} else if len(args) == 3 && args[1] == "system" && args[2] == "commit" {
			showCommitHistory()
		} else if len(args) == 3 && args[1] == "system" && args[2] == "time" {
			showSystemTime()
		} else if len(args) == 2 && args[1] == "system" {
			showSystem()
		} else if len(args) == 2 && args[1] == "version" {
			showVersion()
		} else if len(args) == 2 && args[1] == "resource" {
			showResource()
		} else if len(args) == 3 && args[1] == "chassis" && args[2] == "hardware" {
			showChassisHardware()
		} else if len(args) == 3 && args[1] == "chassis" && args[2] == "environment" {
			showChassisEnvironment()
		} else if len(args) == 2 && args[1] == "users" {
			showUsers()
		} else if len(args) >= 2 && args[1] == "bgp" {
			showBGPCommand(args[2:])
		} else if len(args) >= 2 && args[1] == "traffic" {
			showTraffic(args[2:])
		} else if len(args) == 3 && args[1] == "wireguard" && args[2] == "keypairs" {
			showWireguardKeypairs()
		} else if len(args) == 4 && args[1] == "wireguard" && args[2] == "keypair" {
			showWireguardKeypair(args[3])
		} else if len(args) >= 2 && args[1] == "firewall" {
			showFirewall(args[2:])
		} else if len(args) >= 2 && args[1] == "service" {
			handleServiceShowCommands(args[2:])
		} else {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}

	case "delete":
		if len(args) == 4 && args[1] == "wireguard" && args[2] == "keypair" {
			deleteWireguardKeypair(args[3])
		} else if len(args) > 4 && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Printf("unknown input `%s?'\n", args[4])
		} else if len(args) == 3 && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("error: missing keypair name")
		} else if len(args) >= 2 && args[1] == "service" {
			handleServiceDeleteCommands(args[2:])
		} else if len(args) == 2 && args[1] == "hostname" {
			setHostname(defaultHostname)
		} else if len(args) >= 2 && args[1] == "system" {
			handleSystemDeleteCommands(args[2:])
		} else {
			fmt.Println("Usage: delete hostname | delete system ... | delete service ... | delete firewall ... | delete protocols ... | delete routing-options ...")
		}

	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func lastLoginOf(username string) string {
	output, err := exec.Command("lastlog", "-u", username).Output()
	if err != nil {
		return "-"
	}
	lines := strings.Split(strings.TrimRight(string(output), "\n"), "\n")
	if len(lines) < 2 {
		return "-"
	}
	last := lines[len(lines)-1]
	if strings.Contains(last, "Never") {
		return "never"
	}
	fields := strings.Fields(last)
	if len(fields) < 6 {
		return "-"
	}
	stamp := strings.Join(fields[len(fields)-6:], " ")
	if t, parseErr := time.Parse("Mon Jan 2 15:04:05 -0700 2006", stamp); parseErr == nil {
		return t.Format("2006-01-02 15:04:05")
	}
	return "-"
}

func listAuditLogUsernames() []string {
	data, err := os.ReadFile(auditLog)
	if err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasSuffix(fields[3], ":") {
			continue
		}
		name := strings.TrimSuffix(fields[3], ":")
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func showUsers() {
	accounts := loginAccounts()
	if len(accounts) == 0 {
		fmt.Println("No users configured")
		return
	}

	rows := [][]string{{"Username", "Class", "Services", "SSH keys", "Last login", "Created"}}
	for _, account := range accounts {
		entry := loginEntry(account.username)
		class, created := className(entry.Privilege), valueOrDash(entry.Created)
		if account.uid == 0 {
			class, created = "super-user", "system"
		}
		rows = append(rows, []string{account.username, class, strings.Join(allowedServices(&entry), ","),
			strconv.Itoa(len(readAuthorizedKeys(account.home))), lastLoginOf(account.username), created})
	}
	output := formatColumns(rows)

	if sessions := loginSessions(); len(sessions) > 0 {
		sessionRows := [][]string{{"User", "TTY", "From", "Login since", "Idle"}}
		for _, session := range sessions {
			sessionRows = append(sessionRows, []string{session.user, session.tty, session.from, session.since, valueOrDash(session.idle)})
		}
		output += "\nLogged in:\n" + formatColumns(sessionRows)
	}

	printWithPager(output + "\n" + security.LoginProtectionStatus())
}

func showAuditLog(args []string) {
	if !isLoggingSystemEnabled() {
		fmt.Println("The CLI audit log is disabled")
		fmt.Println("Use 'set system logging audit enable' to resume recording")
		return
	}

	if _, err := os.Stat(auditLog); os.IsNotExist(err) {
		fmt.Println("No audit logs found")
		return
	}

	lines := 50
	filter := ""
	filterType := ""
	readAll := false

	if len(args) > 0 {
		switch args[0] {
		case "last":
			if len(args) != 2 {
				fmt.Println("Usage: show system logging audit last <entries>")
				return
			}
			n, err := strconv.Atoi(args[1])
			if err != nil || n <= 0 {
				fmt.Printf("error: invalid entry count '%s'\n", args[1])
				return
			}
			lines = n
		case "user":
			if len(args) != 2 {
				fmt.Println("Usage: show system logging audit user <username>")
				return
			}
			filter = args[1]
			filterType = "user"
			readAll = true
		case "config", "commit", "today":
			if len(args) != 1 {
				fmt.Printf("unknown input `%s?'\n", args[1])
				return
			}
			switch args[0] {
			case "config":
				filter = "CONFIG"
				filterType = "level"
			case "commit":
				filter = "COMMIT"
				filterType = "level"
			case "today":
				filter = systemNow().Format("2006-01-02")
				filterType = "date"
			}
			readAll = true
		default:
			fmt.Printf("unknown input `%s?'\n", args[0])
			return
		}
	}

	var cmd *exec.Cmd
	if readAll {
		cmd = exec.Command("cat", auditLog)
	} else {
		cmd = exec.Command("tail", "-n", strconv.Itoa(lines), auditLog)
	}
	output, err := cmd.Output()
	if err != nil {
		fmt.Printf("Error reading audit log: %v\n", err)
		return
	}

	var entries []auditEntry
	for _, line := range strings.Split(string(output), "\n") {
		entry, ok := parseAuditLine(line)
		if !ok {
			continue
		}

		switch filterType {
		case "user":
			if !strings.EqualFold(entry.user, filter) {
				continue
			}
		case "level":
			if entry.level != filter {
				continue
			}
		case "date":
			if !strings.HasPrefix(entry.timestamp, filter) {
				continue
			}
		}

		entries = append(entries, entry)
	}

	if len(entries) == 0 {
		fmt.Println("No matching log entries")
		return
	}

	userWidth := len("User")
	for _, entry := range entries {
		if len(entry.user) > userWidth {
			userWidth = len(entry.user)
		}
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("%-19s  %-*s  %-8s  %s\n", "Date/Time", userWidth, "User", "Event", "Message"))
	for _, entry := range entries {
		out.WriteString(fmt.Sprintf("%-19s  %-*s  %-8s  %s\n", entry.timestamp, userWidth, entry.user, auditEventName(entry.level), entry.message))
	}

	printWithPager(out.String())
}

type auditEntry struct {
	timestamp string
	level     string
	user      string
	message   string
}

func parseAuditLine(line string) (auditEntry, bool) {
	var entry auditEntry

	fields := strings.SplitN(strings.TrimSpace(line), " ", 5)
	if len(fields) < 5 {
		return entry, false
	}
	if !strings.HasPrefix(fields[2], "[") || !strings.HasSuffix(fields[2], "]") {
		return entry, false
	}
	if !strings.HasSuffix(fields[3], ":") {
		return entry, false
	}

	entry.timestamp = fields[0] + " " + fields[1]
	entry.level = strings.Trim(fields[2], "[]")
	entry.user = strings.TrimSuffix(fields[3], ":")
	entry.message = fields[4]
	return entry, true
}

func auditEventName(level string) string {
	switch level {
	case "CMD":
		return "command"
	case "CONFIG":
		return "config"
	case "COMMIT":
		return "commit"
	case "INFO":
		return "info"
	case "WARN":
		return "warning"
	case "ERROR":
		return "error"
	}
	return strings.ToLower(level)
}

func showBGPLog(args []string) {
	if !isLoggingBGPEnabled() {
		fmt.Println("Routing logging is disabled")
		fmt.Println("Use 'set system logging routing enable' to record BGP events")
		return
	}

	if len(args) > 0 && args[0] != "last" {
		fmt.Printf("unknown input `%s?'\n", args[0])
		return
	}

	filter, problem := parseEventFilter(args)
	if problem != "" {
		fmt.Println(problem)
		return
	}
	filter.prefix = "BGP_"
	showEvents(filter)
}

var renderFullConfig = false

func viewableConfiguration(output string) string {
	if isSuperUser() {
		return output
	}
	lines := strings.Split(output, "\n")
	for index, line := range lines {
		if line != "" && !strings.HasPrefix(line, "!") {
			lines[index] = redactSecrets(line)
		}
	}
	return strings.Join(lines, "\n")
}

func showConfiguration() {
	printWithPager(viewableConfiguration(buildConfiguration()))
}

func showFullConfiguration() {
	previous := renderFullConfig
	renderFullConfig = true
	output := buildConfiguration()
	renderFullConfig = previous

	printWithPager(viewableConfiguration(output))
}

func renderRunningConfig() []string {
	previous := renderFullConfig
	renderFullConfig = true
	rendered := buildConfiguration()
	renderFullConfig = previous

	var statements []string

	for _, line := range strings.Split(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "set ") || strings.HasPrefix(trimmed, "create ") {
			statements = append(statements, config.Normalize(trimmed))
		}
	}

	return statements
}

func buildConfiguration() string {
	var output strings.Builder

	floofVersion := floofosRelease()

	lastCommitTime := "never"
	lastCommitUser := "unknown"
	rollback0 := fmt.Sprintf("%s/0", rollbackDir)
	if info, err := os.Stat(rollback0); err == nil {
		lastCommitTime = info.ModTime().In(systemZone()).Format("2006-01-02 15:04:05-07:00")
		lastCommitUser = commitUser(rollback0)
	}

	output.WriteString(fmt.Sprintf("!Version FloofOS %s\n", floofVersion))
	output.WriteString(fmt.Sprintf("!Last configuration was updated at %s by %s\n", lastCommitTime, lastCommitUser))
	output.WriteString("!\n")

	if hostname, err := os.ReadFile(hostnameFile); err == nil {
		h := strings.TrimSpace(string(hostname))
		if h != "" {
			output.WriteString(fmt.Sprintf("set hostname %s\n", h))
			output.WriteString("!\n")
		}
	}

	systemLines := []string{}
	if tz, err := os.ReadFile("/etc/timezone"); err == nil {
		t := strings.TrimSpace(string(tz))
		if t != "" {
			systemLines = append(systemLines, fmt.Sprintf("set system time-zone %s", t))
		}
	}
	for _, server := range nameServers() {
		systemLines = append(systemLines, "set system name-server "+server)
	}
	for _, server := range ntpServers() {
		systemLines = append(systemLines, "set system ntp server "+server)
	}
	systemLines = append(systemLines, loggingConfigLines(renderFullConfig)...)
	if len(systemLines) > 0 {
		for _, l := range systemLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

	if userLines := loginConfigLines(renderFullConfig); len(userLines) > 0 {
		for _, l := range userLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

	sshLines := []string{}
	sshPort := "22"
	sshRootLogin := "disable"
	sshPasswordAuth := "enable"
	var sshListenAddrs []string

	sshdConfig, err := os.ReadFile("/etc/ssh/sshd_config")
	if err == nil {
		lines := strings.Split(string(sshdConfig), "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") || trimmed == "" {
				continue
			}
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				switch parts[0] {
				case "Port":
					sshPort = parts[1]
				case "ListenAddress":
					sshListenAddrs = append(sshListenAddrs, parts[1])
				case "PermitRootLogin":
					if strings.ToLower(parts[1]) == "yes" {
						sshRootLogin = "enable"
					} else {
						sshRootLogin = "disable"
					}
				case "PasswordAuthentication":
					if strings.ToLower(parts[1]) == "no" {
						sshPasswordAuth = "disable"
					} else {
						sshPasswordAuth = "enable"
					}
				}
			}
		}
	}

	if renderFullConfig || sshPort != "22" {
		sshLines = append(sshLines, fmt.Sprintf("set service ssh port %s", sshPort))
	}
	isDefaultListenAddr := len(sshListenAddrs) == 0 ||
		(len(sshListenAddrs) == 2 && ((sshListenAddrs[0] == "0.0.0.0" && sshListenAddrs[1] == "::") ||
			(sshListenAddrs[0] == "::" && sshListenAddrs[1] == "0.0.0.0")))
	if (renderFullConfig || !isDefaultListenAddr) && len(sshListenAddrs) > 0 {
		for _, addr := range sshListenAddrs {
			sshLines = append(sshLines, fmt.Sprintf("set service ssh listen-address %s", addr))
		}
	}
	if renderFullConfig || sshRootLogin != "disable" {
		sshLines = append(sshLines, fmt.Sprintf("set service ssh root-login %s", sshRootLogin))
	}
	if renderFullConfig || sshPasswordAuth != "enable" {
		sshLines = append(sshLines, fmt.Sprintf("set service ssh password-auth %s", sshPasswordAuth))
	}
	if limit := security.GetSSHRateLimit(); renderFullConfig || limit != security.DefaultSSHRateLimit {
		sshLines = append(sshLines, fmt.Sprintf("set service ssh rate-limit %d", limit))
	}
	sshLines = append(sshLines, telnetConfigLines(renderFullConfig)...)

	if len(sshLines) > 0 {
		for _, l := range sshLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

	if settings := snmp.Load(); settings.Community != "" && snmp.Enabled() {
		snmpLines := []string{"set service snmp community " + settings.Community}
		if settings.Location != "" {
			snmpLines = append(snmpLines, "set service snmp location "+routing.Quote(settings.Location))
		}
		if settings.Contact != "" {
			snmpLines = append(snmpLines, "set service snmp contact "+routing.Quote(settings.Contact))
		}
		for _, l := range snmpLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

	vppCommands := getVPPConfigGroupedClean()
	if len(vppCommands) > 0 {
		for _, group := range vppCommands {
			for _, cmd := range group {
				output.WriteString(cmd + "\n")
			}
			output.WriteString("!\n")
		}
	}

	output.WriteString(tailRunningConfig())
	output.WriteString(routingRunningConfig())
	output.WriteString(firewallRunningConfig())

	output.WriteString("end\n")
	return output.String()
}

func getVPPConfigGrouped() [][]string {
	var allCommands []string

	for _, file := range []string{"/etc/vpp/config/head.vpp", "/etc/vpp/config/vppcfg.vpp", "/etc/vpp/config/tail.vpp"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			allCommands = append(allCommands, trimmed)
		}
	}

	if len(allCommands) == 0 {
		return nil
	}

	groups := make(map[string][]string)
	groupOrder := []string{}

	for _, cmd := range allCommands {
		parts := strings.Fields(cmd)
		var prefix string
		if len(parts) >= 2 {
			prefix = parts[0] + " " + parts[1]
			if prefix == "set interface" && len(parts) >= 3 {
				thirdWord := parts[2]
				if thirdWord == "state" || thirdWord == "ip" || thirdWord == "mtu" || thirdWord == "rx-mode" {
					prefix = prefix + " " + thirdWord
				}
			}
		} else if len(parts) == 1 {
			prefix = parts[0]
		} else {
			continue
		}

		if _, exists := groups[prefix]; !exists {
			groupOrder = append(groupOrder, prefix)
		}
		groups[prefix] = append(groups[prefix], cmd)
	}

	var result [][]string
	for _, prefix := range groupOrder {
		result = append(result, groups[prefix])
	}

	return result
}

func getVPPConfigGroupedClean() [][]string {
	var allCommands []string
	seen := map[string]bool{}

	for _, file := range []string{"/etc/vpp/config/head.vpp", vppcfgConfigFile} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			if strings.HasPrefix(trimmed, "comment {") || strings.HasPrefix(trimmed, "wait ") {
				continue
			}
			if fields := strings.Fields(trimmed); len(fields) == 5 && fields[0] == "set" && fields[1] == "interface" && fields[2] == "tag" && fields[4] == "vppcfg" {
				continue
			}
			if seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			allCommands = append(allCommands, trimmed)
		}
	}

	if len(allCommands) == 0 {
		return nil
	}

	groups := make(map[string][]string)
	groupOrder := []string{}

	for _, cmd := range allCommands {
		parts := strings.Fields(cmd)
		var prefix string
		if len(parts) >= 2 {
			prefix = parts[0] + " " + parts[1]
			if prefix == "set interface" && len(parts) >= 3 {
				thirdWord := parts[2]
				if thirdWord == "state" || thirdWord == "ip" || thirdWord == "mtu" || thirdWord == "rx-mode" {
					prefix = prefix + " " + thirdWord
				}
			}
			if prefix == "lcp create" {
				prefix = "lcp create"
			}
		} else if len(parts) == 1 {
			prefix = parts[0]
		} else {
			continue
		}

		if _, exists := groups[prefix]; !exists {
			groupOrder = append(groupOrder, prefix)
		}
		groups[prefix] = append(groups[prefix], cmd)
	}

	var result [][]string
	for _, prefix := range groupOrder {
		result = append(result, groups[prefix])
	}

	return result
}

func isBIRDCommand(line string) bool {
	birdCmds := []string{"protocols", "symbols", "route", "filter", "enable", "disable", "restart", "reload"}

	args := strings.Fields(line)
	if len(args) == 0 {
		return false
	}

	firstWord := args[0]
	for _, cmd := range birdCmds {
		if firstWord == cmd {
			return true
		}
	}

	if firstWord == "show" && len(args) > 1 {
		secondWord := args[1]
		for _, cmd := range birdCmds {
			if secondWord == cmd {
				return true
			}
		}
	}

	return false
}

func isFloofOSCommand(line string) bool {
	args := strings.Fields(line)
	if len(args) == 0 {
		return false
	}

	firstWord := args[0]

	if firstWord == "commit" || firstWord == "backup" || firstWord == "rollback" {
		return true
	}

	if firstWord == "create" && len(args) >= 2 {
		if args[1] == "wireguard" {
			return true
		}
	}
	if firstWord == "delete" && len(args) >= 2 {
		if args[1] == "service" || args[1] == "wireguard" || args[1] == "bgp" ||
			args[1] == "hostname" || args[1] == "system" {
			return true
		}
	}

	if firstWord == "edit" && len(args) >= 2 {
		if args[1] == "bgp" {
			return true
		}
	}

	if firstWord == "set" && len(args) >= 2 {
		secondWord := args[1]
		if secondWord == "bgp" || secondWord == "hostname" ||
			secondWord == "service" ||
			secondWord == "all" {
			return true
		}
		return false
	}

	if firstWord == "show" {
		if len(args) == 1 {
			return true
		}
		secondWord := args[1]
		if secondWord == "running-config" || secondWord == "backups" || secondWord == "backup" ||
			secondWord == "system" || secondWord == "resource" || secondWord == "users" || secondWord == "log" || secondWord == "chassis" ||
			secondWord == "firewall" || secondWord == "service" || (secondWord == "version" && len(args) == 2) {
			return true
		}
		if secondWord == "traffic" {
			return true
		}
		if secondWord == "wireguard" && len(args) >= 3 {
			if args[2] == "keypair" || args[2] == "keypairs" {
				return true
			}
		}
	}

	return false
}

func showBGPCommand(args []string) {
	if len(args) == 0 {
		showBGPSummary()
		return
	}

	switch args[0] {
	case "summary":
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}
		showBGPSummary()

	case "logging":
		showBGPLog(args[1:])

	case "bmp":
		showBGPBMP(args[1:])

	case "peer":
		if len(args) < 2 {
			fmt.Println("Usage: show bgp peer <name> [summary | advertised-routes | received-routes | rejected-routes | effective]")
			return
		}
		if len(args) == 2 {
			showBGPPeer(args[1])
			return
		}
		if len(args) > 3 {
			fmt.Printf("unknown input `%s?'\n", args[3])
			return
		}
		switch args[2] {
		case "effective":
			showBGPPeerEffective(args[1])
		case "summary":
			showBGPPeerDetail(args[1])
		case "advertised-routes":
			showBGPPeerAdvertisedRoutes(args[1])
		case "received-routes":
			showBGPPeerReceivedRoutes(args[1])
		case "rejected-routes":
			showBGPPeerRejectedRoutes(args[1])
		default:
			fmt.Printf("unknown input `%s?'\n", args[2])
		}

	case "neighbor":
		if len(args) < 2 {
			fmt.Println("Usage: show bgp neighbor <ip-address> [summary]")
			return
		}
		if len(args) == 2 {
			showBGPNeighbor(args[1])
			return
		}
		if len(args) > 3 || args[2] != "summary" {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return
		}
		showBGPNeighborDetail(args[1])

	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

type bgpSession struct {
	peer       string
	as         string
	neighbor   string
	received   int
	advertised int
	since      string
	state      string
}

var bgpStates = map[string]bool{"Idle": true, "Connect": true, "Active": true, "OpenSent": true, "OpenConfirm": true, "Established": true}

func parsePathvectorStatus(raw string) ([]bgpSession, string) {
	var sessions []bgpSession
	rpki := ""

	for _, line := range strings.Split(raw, "\n") {
		if strings.Contains(line, "level=") || strings.HasPrefix(strings.TrimSpace(line), "time=") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] == "PEER" {
			continue
		}

		if fields[1] == "-" {
			if rpki == "" && strings.HasPrefix(strings.ToLower(fields[0]), "rpki") {
				state := "down"
				if fields[3] == "up" {
					state = "up"
				}
				rpki = fmt.Sprintf("%s (%s ROAs)", state, fields[4])
			}
			continue
		}

		session := bgpSession{peer: fields[0], as: fields[1], neighbor: fields[2]}
		rest := fields[4:]
		if len(rest) >= 2 {
			received, receivedErr := strconv.Atoi(rest[0])
			advertised, advertisedErr := strconv.Atoi(rest[1])
			if receivedErr == nil && advertisedErr == nil {
				session.received, session.advertised, rest = received, advertised, rest[2:]
			}
		}
		if len(rest) > 0 {
			session.since, rest = rest[0], rest[1:]
			if strings.Contains(session.since, "-") && len(rest) > 0 && clockPattern.MatchString(rest[0]) {
				session.since, rest = session.since+" "+rest[0], rest[1:]
			}
		}

		switch {
		case len(rest) > 0 && bgpStates[rest[0]]:
			session.state = rest[0]
		case len(rest) > 0:
			session.state = strings.Join(rest, " ")
		case fields[3] == "up":
			session.state = "Established"
		default:
			session.state = "Down"
		}

		sessions = append(sessions, session)
	}

	return sessions, rpki
}

func formatBGPUptime(since string) string {
	started, err := time.ParseInLocation("2006-01-02 15:04:05", since, time.Local)
	if err != nil {
		clock, clockErr := time.ParseInLocation("15:04:05", since, time.Local)
		if clockErr != nil {
			return since
		}
		now := time.Now()
		started = time.Date(now.Year(), now.Month(), now.Day(),
			clock.Hour(), clock.Minute(), clock.Second(), 0, time.Local)
	}

	elapsed := time.Since(started)
	if elapsed < 0 {
		return since
	}

	days := int(elapsed.Hours()) / 24
	hours := int(elapsed.Hours()) % 24
	minutes := int(elapsed.Minutes()) % 60
	seconds := int(elapsed.Seconds()) % 60

	if days > 0 {
		return fmt.Sprintf("%dd %02d:%02d:%02d", days, hours, minutes, seconds)
	}
	return fmt.Sprintf("%02d:%02d:%02d", hours, minutes, seconds)
}

func bgpSessionTable(sessions []bgpSession) string {
	peerWidth := len("Peer")
	asWidth := len("AS")
	neighborWidth := len("Neighbor")
	stateWidth := len("State")

	for _, session := range sessions {
		if len(session.peer) > peerWidth {
			peerWidth = len(session.peer)
		}
		if len(session.as) > asWidth {
			asWidth = len(session.as)
		}
		if len(session.neighbor) > neighborWidth {
			neighborWidth = len(session.neighbor)
		}
		if len(session.state) > stateWidth {
			stateWidth = len(session.state)
		}
	}

	var table strings.Builder
	table.WriteString(fmt.Sprintf("%-*s  %-*s  %-*s  %-*s  %10s  %10s  %s\n",
		peerWidth, "Peer", asWidth, "AS", neighborWidth, "Neighbor", stateWidth, "State",
		"Received", "Advertised", "Up/Down"))

	for _, session := range sessions {
		table.WriteString(fmt.Sprintf("%-*s  %-*s  %-*s  %-*s  %10d  %10d  %s\n",
			peerWidth, session.peer, asWidth, session.as, neighborWidth, session.neighbor,
			stateWidth, session.state, session.received, session.advertised,
			formatBGPUptime(session.since)))
	}

	return table.String()
}

func pathvectorFailure(raw string) (string, bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, "level=fatal") && !strings.Contains(line, "level=error") {
			continue
		}

		message := strings.TrimSpace(line)
		if index := strings.Index(message, "msg="); index >= 0 {
			message = strings.Trim(strings.TrimSpace(message[index+4:]), "\"")
		}

		message = strings.ReplaceAll(message, "\\n", " | ")
		return message, true
	}

	return "", false
}

func pathvectorStatus() ([]bgpSession, string, bool) {
	output, err := exec.Command("pathvector", "status").CombinedOutput()
	raw := string(output)

	if err != nil && len(output) == 0 {
		fmt.Printf("error: pathvector status failed: %v\n", err)
		fmt.Println("Make sure pathvector is installed and BGP is configured")
		return nil, "", false
	}

	if message, failed := pathvectorFailure(raw); failed {
		if _, configured := runningRoutingConfig().GlobalValue("set protocols bgp asn <ASN>"); !configured {
			return nil, "", true
		}
		fmt.Println("error: pathvector could not read the BGP configuration")
		if message != "" {
			fmt.Printf("  %s\n", message)
		}
		return nil, "", false
	}

	sessions, rpki := parsePathvectorStatus(raw)
	return sessions, rpki, true
}

func showBGPSummary() {
	sessions, rpki, ok := pathvectorStatus()
	if !ok {
		return
	}

	established := 0
	received := 0
	advertised := 0
	for _, session := range sessions {
		if strings.EqualFold(session.state, "Established") {
			established++
		}
		received += session.received
		advertised += session.advertised
	}

	localAS := "-"
	routerID := "-"
	running := runningRoutingConfig()
	if value, found := running.GlobalValue("set protocols bgp asn <ASN>"); found {
		localAS = value
	}
	if value, found := running.GlobalValue("set routing-options router-id <IPv4>"); found {
		routerID = value
	}
	configured := len(running.Peers)

	var out strings.Builder
	out.WriteString("\nBGP Summary\n\n")
	out.WriteString(fmt.Sprintf("  Local AS:      %s\n", localAS))
	out.WriteString(fmt.Sprintf("  Router ID:     %s\n", routerID))
	if rpki != "" {
		out.WriteString(fmt.Sprintf("  RPKI:          %s\n", rpki))
	}
	out.WriteString(fmt.Sprintf("  Peers:         %d configured\n", configured))
	out.WriteString(fmt.Sprintf("  Sessions:      %d total, %d established, %d down\n",
		len(sessions), established, len(sessions)-established))
	out.WriteString(fmt.Sprintf("  Prefixes:      %d received, %d advertised\n", received, advertised))
	if stations := running.BMPStations(); len(stations) > 0 {
		bmp, _ := bmpSessions()
		out.WriteString(fmt.Sprintf("  BMP:           %s\n", bmpSummary(stations, bmp)))
	}

	out.WriteString("\n")
	out.WriteString(bgpSessionTable(sessions))
	printWithPager(out.String())
}

func showBGPPeer(peerName string) {
	sessions, _, ok := pathvectorStatus()
	if !ok {
		return
	}

	var matched []bgpSession
	needle := strings.ToLower(peerName)
	for _, session := range sessions {
		if strings.Contains(strings.ToLower(session.peer), needle) {
			matched = append(matched, session)
		}
	}

	if len(matched) == 0 {
		fmt.Printf("No BGP peer matching '%s' found\n", peerName)
		return
	}

	printWithPager("\n" + bgpSessionTable(matched))
}

func showBGPPeerDetail(peerName string) {
	cmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "protocols")
	output, err := cmd.CombinedOutput()

	if err != nil {
		fmt.Printf("error: BIRD command failed: %v\n", err)
		fmt.Println("Make sure BIRD is running in dataplane namespace")
		return
	}

	lines := strings.Split(string(output), "\n")
	var matchingProtocols []string

	peerUpper := strings.ToUpper(peerName)
	peerNoDash := strings.ReplaceAll(peerUpper, "-", "")
	peerWithUnderscore := strings.ReplaceAll(peerUpper, "-", "_")

	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		protoName := fields[0]
		protoUpper := strings.ToUpper(protoName)

		if strings.Contains(protoUpper, peerNoDash) || strings.Contains(protoUpper, peerWithUnderscore) || strings.Contains(protoUpper, peerUpper) {
			found := false
			for _, p := range matchingProtocols {
				if p == protoName {
					found = true
					break
				}
			}
			if !found {
				matchingProtocols = append(matchingProtocols, protoName)
			}
		}
	}

	if len(matchingProtocols) == 0 {
		fmt.Printf("No BIRD protocol matching '%s' found\n", peerName)
		fmt.Println("Note: BIRD protocol names follow pattern: PEERNAME_AS{asn}_v{4|6}")
		fmt.Println("                                          Dashes in peer names are removed (ibgp-cyber -> IBGPCYBER)")
		return
	}

	var allOutput strings.Builder
	for i, proto := range matchingProtocols {
		if i > 0 {
			allOutput.WriteString("\n---\n\n")
		}
		detailCmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "protocols", "all", proto)
		detailOutput, detailErr := detailCmd.CombinedOutput()

		if detailErr != nil {
			allOutput.WriteString(fmt.Sprintf("Error getting details for %s: %v\n", proto, detailErr))
			continue
		}

		allOutput.WriteString(alignProtocolTable(cleanBIRDOutput(string(detailOutput))))
	}
	printWithPager(allOutput.String())
}

func handleCustomBIRDCommand(args []string) bool {
	if len(args) >= 4 && args[0] == "show" && args[1] == "route" && args[2] == "origin-as" {
		showRouteOriginAS(args[3])
		return true
	}

	if len(args) >= 4 && args[0] == "show" && args[1] == "route" && args[2] == "transit-as" {
		showRouteTransitAS(args[3])
		return true
	}

	if len(args) >= 4 && args[0] == "show" && args[1] == "route" && args[2] == "community" {
		showRouteCommunity(args[3])
		return true
	}

	if len(args) >= 4 && args[0] == "show" && args[1] == "route" && args[2] == "rpki" {
		if len(args) == 5 {
			showRouteRPKICheck(args[3], args[4])
			return true
		}
		showRouteRPKIStatus(args[3])
		return true
	}

	if len(args) >= 2 && args[0] == "clear" && args[1] == "bgp" {
		switch {
		case len(args) == 5 && args[2] == "peer" && args[4] == "soft":
			clearBGPPeerSoft(args[3])
		case len(args) == 5 && args[2] == "peer" && args[4] == "hard":
			clearBGPPeerHard(args[3])
		case len(args) > 2 && args[2] != "peer":
			fmt.Printf("unknown input `%s?'\n", args[2])
		case len(args) > 5:
			fmt.Printf("unknown input `%s?'\n", args[5])
		case len(args) == 5:
			fmt.Printf("unknown input `%s?'\n", args[4])
		default:
			fmt.Println("Usage: clear bgp peer <NAME> soft|hard")
		}
		return true
	}

	return false
}

func executeBIRDRaw(birdCmd string) (string, error) {
	cmdArgs := append([]string{"netns", "exec", "dataplane", "birdc"}, strings.Fields(birdCmd)...)
	cmd := exec.Command("ip", cmdArgs...)
	output, err := cmd.CombinedOutput()
	if interruptedByUser(err) {
		fmt.Println()
		return string(output), nil
	}
	return string(output), err
}

func showRouteOriginAS(asn string) {
	if _, err := strconv.Atoi(asn); err != nil {
		fmt.Printf("error: invalid ASN '%s' - must be a number\n", asn)
		return
	}
	birdCmd := fmt.Sprintf("show route where bgp_path.last = %s all", asn)
	output, err := executeBIRDRaw(birdCmd)

	if len(output) > 0 {
		cleaned := cleanBIRDOutput(output)
		printWithPager(cleaned)
	}
	if err != nil && len(output) == 0 {
		fmt.Printf("Error executing BIRD command: %v\n", err)
	}
}

func showRouteTransitAS(asn string) {
	if _, err := strconv.Atoi(asn); err != nil {
		fmt.Printf("error: invalid ASN '%s' - must be a number\n", asn)
		return
	}
	birdCmd := fmt.Sprintf("show route where bgp_path ~ [ %s ] all", asn)
	output, err := executeBIRDRaw(birdCmd)

	if len(output) > 0 {
		cleaned := cleanBIRDOutput(output)
		printWithPager(cleaned)
	}
	if err != nil && len(output) == 0 {
		fmt.Printf("Error executing BIRD command: %v\n", err)
	}
}

func showRouteCommunity(tag string) {
	parts := strings.Split(tag, ":")
	var birdCmd string

	if len(parts) == 3 {
		birdCmd = fmt.Sprintf("show route where (%s, %s, %s) ~ bgp_large_community all", parts[0], parts[1], parts[2])
	} else if len(parts) == 2 {
		birdCmd = fmt.Sprintf("show route where (%s, %s) ~ bgp_community all", parts[0], parts[1])
	} else {
		commaParts := strings.SplitN(tag, ",", 2)
		if len(commaParts) == 2 {
			birdCmd = fmt.Sprintf("show route where (%s, %s) ~ bgp_community all", commaParts[0], commaParts[1])
		} else {
			fmt.Println("error: invalid community format")
			fmt.Println("  Standard community: A:B or A,B          (e.g. 65000:100)")
			fmt.Println("  Large community:                        A:B:C        (e.g. 65000:100:200)")
			return
		}
	}

	output, err := executeBIRDRaw(birdCmd)

	if len(output) > 0 {
		cleaned := cleanBIRDOutput(output)
		printWithPager(cleaned)
	}
	if err != nil && len(output) == 0 {
		fmt.Printf("Error executing BIRD command: %v\n", err)
	}
}

func showRouteRPKIStatus(status string) {
	var roaConst string
	switch strings.ToLower(status) {
	case "valid":
		roaConst = "ROA_VALID"
	case "invalid":
		roaConst = "ROA_INVALID"
	case "unknown":
		roaConst = "ROA_UNKNOWN"
	default:
		fmt.Printf("error: invalid RPKI status '%s'\n", status)
		fmt.Println("  Valid options: valid, invalid, unknown")
		return
	}

	birdCmd := fmt.Sprintf("show route where (net.type = NET_IP4 && roa_check(rpki4, net, bgp_path.last) = %s) || (net.type = NET_IP6 && roa_check(rpki6, net, bgp_path.last) = %s) all", roaConst, roaConst)
	output, err := executeBIRDRaw(birdCmd)
	if rpkiTablesMissing(output) {
		return
	}

	if len(output) > 0 {
		cleaned := cleanBIRDOutput(output)
		printWithPager(cleaned)
	}
	if err != nil && len(output) == 0 {
		fmt.Printf("Error executing BIRD command: %v\n", err)
	}
}

func showRouteRPKICheck(prefix string, asn string) {
	if _, err := strconv.Atoi(asn); err != nil {
		fmt.Printf("error: invalid ASN '%s' - must be a number\n", asn)
		return
	}

	roaTable := "rpki4"
	if strings.Contains(prefix, ":") {
		roaTable = "rpki6"
	}

	birdCmd := fmt.Sprintf("eval roa_check(%s, %s, %s)", roaTable, prefix, asn)
	output, err := executeBIRDRaw(birdCmd)
	if rpkiTablesMissing(output) {
		return
	}

	if err != nil && len(output) == 0 {
		fmt.Printf("Error executing BIRD command: %v\n", err)
		return
	}

	result := strings.TrimSpace(output)
	re := regexp.MustCompile(`\(enum \d+\)\s*(\d+)`)
	matches := re.FindStringSubmatch(result)

	if len(matches) >= 2 {
		var statusText string
		switch matches[1] {
		case "0":
			statusText = "UNKNOWN"
		case "1":
			statusText = "VALID"
		case "2":
			statusText = "INVALID"
		default:
			statusText = fmt.Sprintf("UNKNOWN_VALUE(%s)", matches[1])
		}
		fmt.Printf("RPKI validation for %s origin AS%s: %s\n", prefix, asn, statusText)
	} else if cleaned := strings.TrimSpace(cleanBIRDOutput(result)); cleaned != "" {
		fmt.Println(cleaned)
	}
}

func rpkiTablesMissing(output string) bool {
	if !strings.Contains(output, "CF_SYM_UNDEFINED") {
		return false
	}
	fmt.Println("error: there are no RPKI tables, RPKI runs with protocols bgp when 'set protocols bgp rpki' is enabled")
	lastCommandFailed = true
	return true
}

func clearBGPPeerSoft(peerName string) {
	protocols := findMatchingBIRDProtocols(peerName)
	if len(protocols) == 0 {
		return
	}

	for _, proto := range protocols {
		cmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "reload", proto)
		output, err := cmd.CombinedOutput()

		if len(output) > 0 {
			cleaned := cleanBIRDOutput(string(output))
			fmt.Print(cleaned)
		}
		if err != nil && len(output) == 0 {
			fmt.Printf("Error reloading protocol %s: %v\n", proto, err)
		}
	}
}

func clearBGPPeerHard(peerName string) {
	protocols := findMatchingBIRDProtocols(peerName)
	if len(protocols) == 0 {
		return
	}

	for _, proto := range protocols {
		cmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "restart", proto)
		output, err := cmd.CombinedOutput()

		if len(output) > 0 {
			cleaned := cleanBIRDOutput(string(output))
			fmt.Print(cleaned)
		}
		if err != nil && len(output) == 0 {
			fmt.Printf("Error restarting protocol %s: %v\n", proto, err)
		}
	}
}

func findMatchingBIRDProtocols(peerName string) []string {
	cmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "protocols")
	output, err := cmd.CombinedOutput()

	if err != nil {
		fmt.Printf("error: BIRD command failed: %v\n", err)
		fmt.Println("Make sure BIRD is running in dataplane namespace")
		return nil
	}

	return peerProtocols(peerName, string(output))
}

var peerProtocolSuffix = regexp.MustCompile(`^_AS\d+_v[46](_\d+)?$`)

func peerProtocols(peerName, protocols string) []string {
	sanitized := routing.Sanitize(peerName)
	var matching []string
	for _, line := range strings.Split(protocols, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || sanitized == "" {
			continue
		}
		if rest, found := strings.CutPrefix(fields[0], sanitized); found && peerProtocolSuffix.MatchString(rest) && !hasToken(matching, fields[0]) {
			matching = append(matching, fields[0])
		}
	}

	if len(matching) == 0 {
		fmt.Printf("error: BGP peer '%s' has no BIRD session\n", peerName)
		fmt.Printf("  its sessions are named %s_AS<asn>_v4 and %s_AS<asn>_v6, see 'show protocols'\n", sanitized, sanitized)
	}
	return matching
}

func showBGPPeerAdvertisedRoutes(peerName string) {
	protocols := findMatchingBIRDProtocols(peerName)
	if len(protocols) == 0 {
		return
	}

	var allOutput strings.Builder
	for i, proto := range protocols {
		if i > 0 {
			allOutput.WriteString("\n---\n\n")
		}
		routeCmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "route", "export", proto, "all")
		routeOutput, routeErr := routeCmd.CombinedOutput()

		if routeErr != nil {
			allOutput.WriteString(birdRouteProblem("advertised", proto, string(routeOutput), routeErr))
			continue
		}

		cleaned := cleanBIRDOutput(string(routeOutput))
		allOutput.WriteString(fmt.Sprintf("Advertised routes for %s:\n", proto))
		allOutput.WriteString(cleaned)
	}
	printWithPager(allOutput.String())
}

func showBGPPeerReceivedRoutes(peerName string) {
	protocols := findMatchingBIRDProtocols(peerName)
	if len(protocols) == 0 {
		return
	}

	var allOutput strings.Builder
	for i, proto := range protocols {
		if i > 0 {
			allOutput.WriteString("\n---\n\n")
		}
		if routes, found := importTableRoutes(proto); found {
			allOutput.WriteString(fmt.Sprintf("Received routes for %s (pre-policy, from the import table):\n", proto))
			allOutput.WriteString(routes)
			continue
		}

		routeCmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "route", "protocol", proto, "all")
		routeOutput, routeErr := routeCmd.CombinedOutput()

		if routeErr != nil {
			allOutput.WriteString(birdRouteProblem("received", proto, string(routeOutput), routeErr))
			continue
		}

		cleaned := cleanBIRDOutput(string(routeOutput))
		allOutput.WriteString(fmt.Sprintf("Received routes for %s (post-policy, import table disabled):\n", proto))
		allOutput.WriteString(cleaned)
	}
	printWithPager(allOutput.String())
}

func birdRouteProblem(kind, proto, output string, err error) string {
	if strings.Contains(output, "No valid tables") {
		return fmt.Sprintf("No %s routes for %s, the session is not established\n", kind, proto)
	}
	if message := strings.TrimSpace(cleanBIRDOutput(output)); message != "" {
		return fmt.Sprintf("error: cannot show the %s routes of %s: %s\n", kind, proto, message)
	}
	return fmt.Sprintf("error: cannot show the %s routes of %s: %v\n", kind, proto, err)
}

func importTableRoutes(proto string) (string, bool) {
	var routes strings.Builder
	found := false
	for _, channel := range []string{"ipv4", "ipv6"} {
		name := proto + "." + channel
		output, err := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "route", "import", "table", name, "all").CombinedOutput()
		text := string(output)
		if err != nil || strings.Contains(text, "No import table") || strings.Contains(text, "Channel "+name+" not found") {
			continue
		}
		found = true
		routes.WriteString(cleanBIRDOutput(text))
	}
	return routes.String(), found
}

func showBGPPeerRejectedRoutes(peerName string) {
	protocols := findMatchingBIRDProtocols(peerName)
	if len(protocols) == 0 {
		return
	}

	var allOutput strings.Builder
	for i, proto := range protocols {
		if i > 0 {
			allOutput.WriteString("\n---\n\n")
		}
		routeCmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "route", "filtered", "protocol", proto, "all")
		routeOutput, routeErr := routeCmd.CombinedOutput()

		if routeErr != nil {
			allOutput.WriteString(birdRouteProblem("rejected", proto, string(routeOutput), routeErr))
			continue
		}

		cleaned := cleanBIRDOutput(string(routeOutput))
		allOutput.WriteString(fmt.Sprintf("Rejected routes for %s:\n", proto))
		allOutput.WriteString(cleaned)
	}
	printWithPager(allOutput.String())
}

func showBGPNeighbor(neighborIP string) {
	output, err := exec.Command("pathvector", "status").CombinedOutput()
	if err != nil && len(output) == 0 {
		fmt.Printf("error: pathvector command failed: %v\n", err)
		return
	}

	sessions, _ := parsePathvectorStatus(string(output))
	var matched []bgpSession
	for _, session := range sessions {
		if session.neighbor == neighborIP {
			matched = append(matched, session)
		}
	}
	if len(matched) == 0 {
		fmt.Printf("No BGP neighbor with IP '%s' found\n", neighborIP)
		return
	}
	printWithPager(bgpSessionTable(matched))
}

func showBGPNeighborDetail(neighborIP string) {
	cmd := exec.Command("pathvector", "status")
	output, err := cmd.CombinedOutput()

	if err != nil && len(output) == 0 {
		fmt.Printf("error: pathvector command failed: %v\n", err)
		return
	}

	lines := strings.Split(string(output), "\n")
	var matchedPeer string

	for i, line := range lines {
		if i == 0 {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) >= 3 {
			if fields[2] == neighborIP {
				matchedPeer = fields[0]
				break
			}
		}
	}

	if matchedPeer == "" {
		fmt.Printf("No BGP neighbor with IP '%s' found\n", neighborIP)
		return
	}

	showBGPPeerDetail(matchedPeer)
}

func uptimeText(seconds float64) string {
	days := int(seconds / 86400)
	hours := int(seconds/3600) % 24
	minutes := int(seconds/60) % 60

	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", days, plural(days, "day", "days")))
	}
	if days > 0 || hours > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", hours, plural(hours, "hour", "hours")))
	}
	parts = append(parts, fmt.Sprintf("%d %s", minutes, plural(minutes, "minute", "minutes")))
	return strings.Join(parts, ", ")
}

func showSystem() {
	var out strings.Builder
	line := func(label, value string) {
		out.WriteString(fmt.Sprintf("%-18s %s\n", label+":", value))
	}

	line("Hostname", routerHostname())
	line("Current time", systemNow().Format("2006-01-02 15:04:05 MST"))

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) > 0 {
			seconds, _ := strconv.ParseFloat(fields[0], 64)
			booted := systemNow().Add(-time.Duration(seconds) * time.Second)
			line("Uptime", fmt.Sprintf("%s (booted %s)", uptimeText(seconds), booted.Format("2006-01-02 15:04 MST")))
		}
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(data)); len(fields) >= 3 {
			line("Load average", fmt.Sprintf("%s, %s, %s (1, 5, 15 minutes)", fields[0], fields[1], fields[2]))
		}
	}
	sessions := len(loginSessions())
	line("Users", fmt.Sprintf("%d logged in", sessions))
	line("Dataplane", dataplaneStatus())
	line("Control plane", controlPlaneStatus())
	line("Last commit", lastCommitText())

	fmt.Print(out.String())
}

func dataplaneStatus() string {
	threads := vppctl("show", "threads")
	if !strings.Contains(threads, "vpp_main") {
		return "VPP not running"
	}
	workers := strings.Count(threads, "vpp_wk_")
	up, total := 0, 0
	for _, counters := range parseInterfaceCounters(vppctl("show", "interface")) {
		if counters.name == "local0" {
			continue
		}
		total++
		if counters.enabled {
			up++
		}
	}
	return fmt.Sprintf("VPP running, %d %s, %d of %d interfaces up", workers, plural(workers, "worker", "workers"), up, total)
}

func controlPlaneStatus() string {
	output := birdc("show", "protocols")
	if !strings.Contains(output, "Name") {
		return "BIRD not running"
	}
	up, total := 0, 0
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] == "Name" || fields[0] == "BIRD" {
			continue
		}
		total++
		if fields[3] == "up" {
			up++
		}
	}
	return fmt.Sprintf("BIRD running, %d of %d protocols up", up, total)
}

func lastCommitText() string {
	point := rollbackDir + "/0"
	info, err := os.Stat(point)
	if err != nil {
		return "never"
	}
	text := info.ModTime().In(systemZone()).Format("2006-01-02 15:04:05 MST") + " by " + commitUser(point)
	if comment, err := os.ReadFile(point + ".comment"); err == nil && strings.TrimSpace(string(comment)) != "" {
		text += ", " + strings.TrimSpace(string(comment))
	}
	return text
}

func showSystemTime() {
	var out strings.Builder
	out.WriteString(fmt.Sprintf("Current time:  %s\n", systemNow().Format("2006-01-02 15:04:05 MST")))

	timezone := "unknown"
	if tzOutput, err := exec.Command("timedatectl", "show", "-p", "Timezone", "--value").Output(); err == nil && strings.TrimSpace(string(tzOutput)) != "" {
		timezone = strings.TrimSpace(string(tzOutput))
	} else if data, err := os.ReadFile(timezoneFile); err == nil {
		timezone = strings.TrimSpace(string(data))
	}
	out.WriteString(fmt.Sprintf("Time zone:     %s\n", timezone))

	service := detectNTPService()
	switch {
	case service == "":
		out.WriteString("NTP service:   not installed\n")
	case !isServiceActive(service):
		out.WriteString(fmt.Sprintf("NTP service:   %s (inactive)\n", service))
	default:
		out.WriteString(fmt.Sprintf("NTP service:   %s (active)\n", service))
		if isNTPSynchronized() {
			out.WriteString("NTP sync:      synchronized\n")
		} else {
			out.WriteString("NTP sync:      not synchronized\n")
		}
	}

	var servers []string
	if data, err := os.ReadFile(chronyConfigPath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			switch {
			case len(fields) >= 2 && fields[0] == "server":
				servers = append(servers, fields[1])
			case len(fields) >= 2 && fields[0] == "pool":
				servers = append(servers, fields[1]+" (pool)")
			}
		}
	}
	if len(servers) == 0 {
		out.WriteString("NTP servers:   none, add one with 'set system ntp server <ADDRESS>'\n")
	} else {
		out.WriteString("NTP servers:   " + strings.Join(servers, ", ") + "\n")
	}

	if sources, err := exec.Command("chronyc", "-n", "sources").Output(); err == nil {
		lines := strings.Split(strings.TrimRight(string(sources), "\n"), "\n")
		for index, line := range lines {
			if !strings.HasPrefix(line, "===") || index == 0 || index+1 >= len(lines) {
				continue
			}
			out.WriteString("NTP sources:\n")
			for _, row := range append([]string{lines[index-1]}, lines[index+1:]...) {
				out.WriteString("  " + row + "\n")
			}
			break
		}
	}

	fmt.Print(out.String())
}

func isNTPSynchronized() bool {
	if output, err := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output(); err == nil {
		if strings.TrimSpace(string(output)) == "yes" {
			return true
		}
	}

	if output, err := exec.Command("chronyc", "tracking").Output(); err == nil {
		for _, line := range strings.Split(string(output), "\n") {
			if strings.HasPrefix(line, "Leap status") {
				return strings.Contains(line, "Normal")
			}
		}
	}
	return false
}

func commitUser(rollbackPath string) string {
	if data, err := os.ReadFile(rollbackPath + ".user"); err == nil && strings.TrimSpace(string(data)) != "" {
		return strings.TrimSpace(string(data))
	}
	return "unknown"
}

func showCommitHistory() {
	var out strings.Builder
	for i := 0; i < maxRollbacks; i++ {
		rollbackPath := fmt.Sprintf("%s/%d", rollbackDir, i)
		info, err := os.Stat(rollbackPath)
		if err != nil {
			continue
		}
		out.WriteString(fmt.Sprintf("%-3d %s by %s\n", i, info.ModTime().In(systemZone()).Format("2006-01-02 15:04:05 MST"), commitUser(rollbackPath)))
		if comment, err := os.ReadFile(rollbackPath + ".comment"); err == nil && strings.TrimSpace(string(comment)) != "" {
			out.WriteString("    " + strings.TrimSpace(string(comment)) + "\n")
		}
	}

	if out.Len() == 0 {
		fmt.Println("No commit history")
		return
	}
	printWithPager(out.String())
}

func cleanBIRDOutput(output string) string {
	lines := strings.Split(output, "\n")
	var cleaned []string

	for _, line := range lines {
		if strings.HasPrefix(line, "BIRD") ||
			strings.Contains(line, "ready") ||
			strings.HasPrefix(line, "birdc>") {
			continue
		}
		cleaned = append(cleaned, line)
	}

	return strings.Join(cleaned, "\n")
}

func printWithPager(output string) {
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")

	pageSize := 25

	if suppressPager || len(lines) <= pageSize {
		fmt.Print(output)
		return
	}

	for i := 0; i < pageSize && i < len(lines); i++ {
		fmt.Println(lines[i])
	}

	for i := pageSize; i < len(lines); {
		fmt.Printf("-- more -- (%d/%d) [Space=next page, Enter=next line, q=quit] ", i, len(lines))

		key := readPagerKey()
		fmt.Print("\r\033[K")

		if key == 'q' || key == 'Q' {
			break
		}

		step := 1
		if key == ' ' {
			step = pageSize
		}
		for n := 0; n < step && i < len(lines); n++ {
			fmt.Println(lines[i])
			i++
		}
	}
}

func readPagerKey() byte {
	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err == nil {
		defer term.Restore(int(os.Stdin.Fd()), oldState)

		var buf [1]byte
		if _, readErr := os.Stdin.Read(buf[:]); readErr != nil {
			return 'q'
		}
		return buf[0]
	}

	reader := bufio.NewReader(os.Stdin)
	input, readErr := reader.ReadString('\n')
	if readErr != nil {
		return 'q'
	}
	if strings.TrimSpace(input) == "q" {
		return 'q'
	}
	return '\n'
}

func captureAndPage(fn func()) {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	done := make(chan string)
	go func() {
		var buf bytes.Buffer
		io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()

	w.Close()
	os.Stdout = old

	output := <-done
	r.Close()

	printWithPager(output)
}

func showTracerouteHelp() {
	fmt.Println("  <address>                               Destination IP address or hostname")
	fmt.Println("  asn                                     Show AS for each hop")
	fmt.Println("  source                                  Source IP address")
	fmt.Println("  interface                               Source interface")
}

func executeStartShell() {
	if !shellAccessAllowed() {
		fmt.Println(permissionDenied())
		auditLogWarn(fmt.Sprintf("Denied shell access for user %s", promptUsername()))
		return
	}

	fmt.Println("% Entering UNIX shell")
	fmt.Println()

	shellCmd := exec.Command("/bin/bash", "--login")
	shellCmd.Dir = "/root"
	shellCmd.Stdin = os.Stdin
	shellCmd.Stdout = os.Stdout
	shellCmd.Stderr = os.Stderr
	shellCmd.Env = append(os.Environ(), "HOME=/root", "FLOOFOS_CLI_SESSION=1", "FLOOFCTL_SHELL=1")
	shellCmd.Run()

	fmt.Println()
}

var lookupHost = net.LookupIP

func executeTraceroute(args []string) {
	if len(args) < 2 {
		fmt.Println("error: missing destination address")
		fmt.Println("Usage: traceroute <address> [asn] [source <ip>] [interface <if>]")
		fmt.Println("Type 'traceroute ?' for help")
		return
	}

	destination := args[1]
	var sourceIP string
	var sourceInterface string
	showASN := false

	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "asn":
			showASN = true
		case "source", "interface":
			if i+1 >= len(args) {
				fmt.Printf("error: missing value after %s\n", args[i])
				return
			}
			if args[i] == "source" {
				sourceIP = args[i+1]
			} else {
				sourceInterface = args[i+1]
			}
			i++
		default:
			fmt.Printf("unknown input `%s?'\n", args[i])
			return
		}
	}

	var cmdArgs []string
	cmdArgs = append(cmdArgs, "-n")

	if showASN {
		cmdArgs = append(cmdArgs, "-A")
	}

	if sourceIP != "" {
		cmdArgs = append(cmdArgs, "-s", sourceIP)
	}

	if sourceInterface != "" {
		cmdArgs = append(cmdArgs, "-i", sourceInterface)
	}

	cmdArgs = append(cmdArgs, destination)

	cmd := exec.Command("traceroute", cmdArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if interruptedByUser(err) {
		fmt.Println()
	} else if err != nil {
		fmt.Printf("error: traceroute failed: %v\n", err)
	}
}

func loadHostname() {
	data, err := os.ReadFile(hostnameFile)
	if err == nil {
		currentHostname = strings.TrimSpace(string(data))
		return
	}

	cmd := exec.Command("hostname")
	output, err := cmd.Output()
	if err == nil {
		currentHostname = strings.TrimSpace(string(output))
		return
	}

	currentHostname = "floof"
}

func handleSystemDeleteCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: delete system <logging|login|name-server|ntp|time-zone>")
		return
	}

	switch args[0] {
	case "time-zone":
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}
		if setSystemTimezone([]string{defaultTimezone}) {
			auditLogInfo(fmt.Sprintf("Reset time-zone to default (%s)", defaultTimezone))
		}

	case "logging":
		if !deleteSystemLogging(args[1:]) {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}

	case "login":
		if !deleteSystemLogin(args[1:]) {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}

	case "name-server":
		if !deleteNameServer(args[1:]) {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}

	case "ntp":
		if !deleteNTPServer(args[1:]) {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}

	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func loadUsers() (*UserDatabase, error) {
	data, err := os.ReadFile(usersFile)
	if err != nil {
		if os.IsNotExist(err) {
			return &UserDatabase{Users: []User{}}, nil
		}
		return nil, err
	}

	var db UserDatabase
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, err
	}
	return &db, nil
}

func saveUsers(db *UserDatabase) error {
	os.MkdirAll(filepath.Dir(usersFile), 0755)

	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(usersFile, data, 0600)
}

var (
	hostsFile       = "/etc/hosts"
	hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

func hostnameProblem(name string) string {
	if hostnamePattern.MatchString(name) {
		return ""
	}
	return fmt.Sprintf("invalid hostname '%s' (1-63 letters, digits and '-', not starting or ending with '-')", name)
}

func updateHostsFile(name string) error {
	data, _ := os.ReadFile(hostsFile)
	entry := "127.0.1.1\t" + name
	var lines []string
	replaced := false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "127.0.1.1" {
			if !replaced {
				lines = append(lines, entry)
			}
			replaced = true
			continue
		}
		if line != "" || len(lines) > 0 {
			lines = append(lines, line)
		}
	}
	if !replaced {
		lines = append([]string{entry}, lines...)
	}
	return os.WriteFile(hostsFile, []byte(strings.Join(lines, "\n")+"\n"), 0644)
}

func setHostname(newHostname string) {
	if problem := hostnameProblem(newHostname); problem != "" {
		fmt.Println("error: " + problem)
		return
	}

	fmt.Printf("Setting hostname to '%s'...\n", newHostname)

	if err := exec.Command("hostnamectl", "set-hostname", newHostname).Run(); err != nil {
		if err := os.WriteFile(hostnameFile, []byte(newHostname+"\n"), 0644); err != nil {
			fmt.Printf("error: cannot set the hostname: %v\n", err)
			return
		}
		exec.Command("hostname", newHostname).Run()
	}
	if err := updateHostsFile(newHostname); err != nil {
		fmt.Printf("warning: cannot update %s: %v\n", hostsFile, err)
	}

	currentHostname = newHostname

	auditLogConfig(fmt.Sprintf("Set hostname to '%s'", newHostname))
	fmt.Printf("Success: Hostname set to '%s'\n", newHostname)
}

const (
	backupBaseDir = "/etc/floofos-config"
	backupDir     = "/etc/floofos-config/backups"
	maxRollbacks  = 50
)

var rollbackDir = "/etc/floofos-config/commits"

var configFiles = []string{
	"/etc/pathvector.yml",
	"/etc/vpp/config/head.vpp",
	"/etc/vpp/config/vppcfg.vpp",
	"/etc/vpp/config/tail.vpp",
	"/etc/vpp/dataplane.yaml",
	routingStatementsFile,
	ospfConfigFile,
	firewallStatementsFile,
	firewallBootFile,
	"/etc/floofctl/firewall.json",
	"/etc/floofctl/users.json",
	"/etc/floofctl/log.conf",
	syslogHostsFile,
	"/etc/hostname",
	"/etc/timezone",
	"/etc/nftables.d/floofos.nft",
	"/etc/snmp/snmpd-dataplane.conf",
	"/etc/chrony/chrony.conf",
	"/etc/resolv.conf",
	"/etc/ssh/sshd_config",
}

func initBackupSystem() {
	os.MkdirAll(backupDir, 0755)
	os.MkdirAll(rollbackDir, 0755)
}

var keypairNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func wireguardKeypairNames() []string {
	entries, err := os.ReadDir(wireguardKeyDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if name, found := strings.CutSuffix(entry.Name(), ".private"); found && keypairNamePattern.MatchString(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func wireguardKeypairExists(name string) bool {
	if !keypairNamePattern.MatchString(name) {
		return false
	}
	_, err := os.Stat(filepath.Join(wireguardKeyDir, name+".private"))
	return err == nil
}

func createWireguardKeypair(name string) {
	if name == "" {
		for index := 1; ; index++ {
			name = fmt.Sprintf("wg-key-%d", index)
			if !wireguardKeypairExists(name) {
				break
			}
		}
	}
	if !keypairNamePattern.MatchString(name) {
		fmt.Printf("error: invalid keypair name '%s' (1-64 letters, digits, '.', '_' or '-', starting with a letter or digit)\n", name)
		return
	}
	if wireguardKeypairExists(name) {
		fmt.Printf("error: keypair '%s' already exists\n", name)
		return
	}
	if err := os.MkdirAll(wireguardKeyDir, 0700); err != nil {
		fmt.Printf("error: cannot create %s: %v\n", wireguardKeyDir, err)
		return
	}

	privateKey, err := exec.Command("wg", "genkey").Output()
	if err != nil {
		fmt.Printf("error: wg genkey failed: %v\n", err)
		return
	}
	privateKeyText := strings.TrimSpace(string(privateKey))
	publicCommand := exec.Command("wg", "pubkey")
	publicCommand.Stdin = strings.NewReader(privateKeyText)
	publicKey, err := publicCommand.Output()
	if err != nil {
		fmt.Printf("error: wg pubkey failed: %v\n", err)
		return
	}
	publicKeyText := strings.TrimSpace(string(publicKey))

	privateFile := filepath.Join(wireguardKeyDir, name+".private")
	if err := os.WriteFile(privateFile, []byte(privateKeyText+"\n"), 0600); err != nil {
		fmt.Printf("error: cannot save the private key: %v\n", err)
		return
	}
	if err := os.WriteFile(filepath.Join(wireguardKeyDir, name+".public"), []byte(publicKeyText+"\n"), 0644); err != nil {
		os.Remove(privateFile)
		fmt.Printf("error: cannot save the public key: %v\n", err)
		return
	}

	auditLogInfo(fmt.Sprintf("WireGuard keypair %s generated", name))
	fmt.Printf("WireGuard keypair '%s' generated\n", name)
	fmt.Printf("  Public key:  %s\n", publicKeyText)
	fmt.Printf("  Private key: %s\n", privateKeyText)
	fmt.Printf("Use it with: wireguard create listen-port <PORT> private-key %s src <IP>\n", privateKeyText)
}

func printWireguardKeypair(name string) {
	privateKey, _ := os.ReadFile(filepath.Join(wireguardKeyDir, name+".private"))
	publicKey, _ := os.ReadFile(filepath.Join(wireguardKeyDir, name+".public"))
	private := strings.TrimSpace(string(privateKey))
	if !isSuperUser() {
		private = "(hidden, super-user only)"
	}
	fmt.Printf("Keypair: %s\n", name)
	fmt.Printf("  Public key:  %s\n", strings.TrimSpace(string(publicKey)))
	fmt.Printf("  Private key: %s\n", private)
}

func showWireguardKeypairs() {
	names := wireguardKeypairNames()
	if len(names) == 0 {
		fmt.Println("No WireGuard keypairs, create one with 'create wireguard keypair'")
		return
	}
	for index, name := range names {
		if index > 0 {
			fmt.Println()
		}
		printWireguardKeypair(name)
	}
}

func showWireguardKeypair(name string) {
	if !wireguardKeypairExists(name) {
		fmt.Printf("error: keypair '%s' not found\n", name)
		return
	}
	printWireguardKeypair(name)
}

func deleteWireguardKeypair(name string) {
	if !wireguardKeypairExists(name) {
		fmt.Printf("error: keypair '%s' not found\n", name)
		return
	}
	os.Remove(filepath.Join(wireguardKeyDir, name+".private"))
	os.Remove(filepath.Join(wireguardKeyDir, name+".public"))
	auditLogInfo(fmt.Sprintf("WireGuard keypair %s deleted", name))
	fmt.Printf("WireGuard keypair '%s' deleted\n", name)
}

func createAutoBackup(comment string) {
	initBackupSystem()

	for i := maxRollbacks - 2; i >= 0; i-- {
		oldPath := fmt.Sprintf("%s/%d", rollbackDir, i)
		newPath := fmt.Sprintf("%s/%d", rollbackDir, i+1)

		os.RemoveAll(newPath)

		for _, suffix := range []string{".comment", ".user"} {
			os.Remove(newPath + suffix)
		}

		if _, err := os.Stat(oldPath); err == nil {
			os.Rename(oldPath, newPath)
			os.Rename(oldPath+".comment", newPath+".comment")
			os.Rename(oldPath+".user", newPath+".user")
		}
	}

	rollback0 := fmt.Sprintf("%s/0", rollbackDir)
	os.MkdirAll(rollback0, 0755)
	os.WriteFile(rollback0+".user", []byte(eventUser()), 0644)

	for _, file := range configFiles {
		data, err := os.ReadFile(file)
		if err == nil {
			filename := getFilename(file)
			os.WriteFile(fmt.Sprintf("%s/%s", rollback0, filename), data, 0644)
		}
	}

	if comment != "" {
		os.WriteFile(rollback0+".comment", []byte(comment), 0644)
	}
	os.WriteFile(rollback0+"/running.conf", []byte(strings.Join(renderRunningConfig(), "\n")+"\n"), 0600)
}

func backupExport(name string, exportPath string) {
	initBackupSystem()

	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		fmt.Println("error: invalid backup name")
		return
	}

	os.MkdirAll(exportPath, 0755)

	tarFile := fmt.Sprintf("%s/%s.tar.gz", exportPath, name)

	if _, err := os.Stat(tarFile); err == nil {
		fmt.Printf("error: backup '%s' already exists at %s\n", name, tarFile)
		return
	}

	tempDir, err := os.MkdirTemp("", "floofos-backup-")
	if err != nil {
		fmt.Printf("error: cannot create a temporary directory: %v\n", err)
		return
	}
	defer os.RemoveAll(tempDir)

	fileCount := 0
	for _, file := range configFiles {
		data, err := os.ReadFile(file)
		if err == nil {
			filename := getFilename(file)
			os.WriteFile(fmt.Sprintf("%s/%s", tempDir, filename), data, 0644)
			fileCount++
		}
	}

	if fileCount == 0 {
		fmt.Println("error: no config files found to backup")
		return
	}

	tarCmd := exec.Command("tar", "-czf", tarFile, "-C", tempDir, ".")
	if err := tarCmd.Run(); err != nil {
		fmt.Printf("Error creating backup archive: %v\n", err)
		return
	}

	auditLogInfo(fmt.Sprintf("Backup exported: %s to %s", name, tarFile))
	fmt.Printf("Backup exported: %s\n", tarFile)
	fmt.Printf("Files backed up: %d\n", fileCount)
}

func backupImport(name string, importPath string) {
	initBackupSystem()

	var tarFile string
	if importPath != "" {
		if strings.HasSuffix(importPath, ".tar.gz") {
			tarFile = importPath
		} else {
			tarFile = fmt.Sprintf("%s/%s.tar.gz", importPath, name)
		}
	} else {
		tarFile = fmt.Sprintf("%s/%s.tar.gz", backupDir, name)
	}

	if _, err := os.Stat(tarFile); err != nil {
		fmt.Printf("error: backup '%s' not found\n", tarFile)
		fmt.Println("Use 'show backups' to list available backups")
		return
	}

	tempDir, err := os.MkdirTemp("", "floofos-restore-")
	if err != nil {
		fmt.Printf("error: cannot create a temporary directory: %v\n", err)
		return
	}
	defer os.RemoveAll(tempDir)

	tarCmd := exec.Command("tar", "-xzf", tarFile, "-C", tempDir)
	if err := tarCmd.Run(); err != nil {
		fmt.Printf("Error extracting backup archive: %v\n", err)
		return
	}

	restoredCount := 0
	for _, file := range configFiles {
		filename := getFilename(file)
		backupFile := fmt.Sprintf("%s/%s", tempDir, filename)

		data, err := os.ReadFile(backupFile)
		if err != nil {
			continue
		}

		dir := filepath.Dir(file)
		os.MkdirAll(dir, 0755)

		if err := os.WriteFile(file, data, 0644); err != nil {
			fmt.Printf("warning: failed to restore %s: %v\n", file, err)
			continue
		}
		restoredCount++
	}

	if restoredCount == 0 {
		fmt.Println("error: no files were restored from backup")
		return
	}

	routingRegenerate = true
	firewallRegenerate = true
	markVPPRestore()
	writeTailJournal(readTailJournal())
	resetHelpCache()
	if configSession.Open() {
		configSession.Committed(renderRunningConfig())
	}
	hasUnsavedChanges = true
	auditLogInfo(fmt.Sprintf("Backup imported: %s (%d files)", name, restoredCount))
	fmt.Printf("Configuration imported from: %s\n", tarFile)
	fmt.Printf("Files restored: %d\n", restoredCount)
	fmt.Println()
	fmt.Println("Run 'commit' to apply changes")
	fmt.Println("Reboot required after commit: run 'system reboot'")
}

var pendingVPPRestore string

func vppConfigFiles() []string {
	return []string{headVppFile, vppcfgConfigFile, tailVppFile, vppcfgDumpFile}
}

func vppStatement(statement string) bool {
	tokens := config.Tokenize(statement)
	return len(tokens) > 0 && !isFloofOSHelpTopic(tokens) && !routing.IsGrammar(tokens)
}

func vppFilesDiffer(rollbackPath string) bool {
	for _, file := range vppConfigFiles() {
		saved, savedErr := os.ReadFile(filepath.Join(rollbackPath, getFilename(file)))
		live, liveErr := os.ReadFile(file)
		if savedErr == nil && (liveErr != nil || !bytes.Equal(saved, live)) {
			return true
		}
	}
	return false
}

func restoreRollback(num int) {
	rollbackPath := fmt.Sprintf("%s/%d", rollbackDir, num)

	if _, err := os.Stat(rollbackPath); err != nil {
		fmt.Printf("error: rollback %d not found\n", num)
		fmt.Println("Type 'rollback ?' for available rollback points")
		return
	}

	data, err := os.ReadFile(filepath.Join(rollbackPath, "running.conf"))
	if err != nil {
		restoreRollbackFiles(num, rollbackPath)
		return
	}

	if !configSession.Open() {
		configSession.Begin(renderRunningConfig())
		sessionGeneration = commitGeneration()
	}
	var candidate []string
	for _, statement := range configSession.Active() {
		if vppStatement(statement) {
			candidate = append(candidate, statement)
		}
	}
	for _, statement := range strings.Split(string(data), "\n") {
		if statement = strings.TrimSpace(statement); statement != "" && !vppStatement(statement) {
			candidate = append(candidate, statement)
		}
	}
	configSession.Replace(candidate)

	pendingVPPRestore = ""
	if vppFilesDiffer(rollbackPath) {
		pendingVPPRestore = rollbackPath
	}
	hasUnsavedChanges = pendingChangeCount() > 0
	resetHelpCache()

	logEvent(facilityUser, severityNotice, "ROLLBACK", "user %s loaded rollback %d", eventUser(), num)
	fmt.Println("load complete")
	if pendingVPPRestore != "" {
		fmt.Printf("note: the interface configuration of rollback %d differs, commit loads it for the next reboot\n", num)
	}
	fmt.Println("review the changes with 'show compare', then commit, or discard them with 'rollback 0'")
}

func loadPendingVPPRestore() {
	if pendingVPPRestore == "" {
		return
	}
	for _, file := range vppConfigFiles() {
		if data, err := os.ReadFile(filepath.Join(pendingVPPRestore, getFilename(file))); err == nil {
			os.WriteFile(file, data, 0644)
		}
	}
	markVPPRestore()
	writeTailJournal(readTailJournal())
	pendingVPPRestore = ""
}

func restoreRollbackFiles(num int, rollbackPath string) {
	if !restoreConfigFiles(rollbackPath) {
		fmt.Println("Rollback failed")
		return
	}

	routingRegenerate = true
	firewallRegenerate = true
	markVPPRestore()
	writeTailJournal(readTailJournal())
	resetHelpCache()
	if configSession.Open() {
		configSession.Committed(renderRunningConfig())
	}

	logEvent(facilityUser, severityNotice, "ROLLBACK", "user %s loaded rollback %d", eventUser(), num)
	hasUnsavedChanges = true
	fmt.Println("Configuration loaded from rollback point")
	fmt.Println("Run 'commit' to apply changes")
	fmt.Println("Reboot required after commit: run 'system reboot'")
}

func restoreConfigFiles(sourcePath string) bool {
	for _, file := range configFiles {
		filename := getFilename(file)
		backupFile := fmt.Sprintf("%s/%s", sourcePath, filename)

		data, err := os.ReadFile(backupFile)
		if err != nil {
			if os.IsNotExist(err) {
				if file == routingStatementsFile || file == ospfConfigFile || file == syslogHostsFile || file == firewallStatementsFile || file == firewallBootFile {
					os.Remove(file)
				}
				continue
			}
			fmt.Printf("error: failed to read %s\n", filename)
			return false
		}

		dir := filepath.Dir(file)
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Printf("error: failed to create directory for %s\n", filename)
			return false
		}

		err = os.WriteFile(file, data, 0644)
		if err != nil {
			fmt.Printf("error: failed to write %s\n", filename)
			return false
		}
	}
	return true
}

func logConfEnabled(key string) bool {
	data, err := os.ReadFile(logConfFile)
	if err != nil {
		return true
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+"=") {
			return strings.TrimPrefix(line, key+"=") == "true"
		}
	}
	return true
}

func isLoggingSystemEnabled() bool {
	return logConfEnabled("LOGGING_SYSTEM_ENABLED")
}

func isLoggingBGPEnabled() bool {
	return logConfEnabled("LOGGING_BGP_ENABLED")
}

func setLogConfig(key string, value bool) error {
	os.MkdirAll(filepath.Dir(logConfFile), 0755)

	var content string
	data, err := os.ReadFile(logConfFile)
	if err == nil {
		content = string(data)
	}

	lines := strings.Split(content, "\n")
	found := false
	newValue := "false"
	if value {
		newValue = "true"
	}

	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), key+"=") {
			lines[i] = key + "=" + newValue
			found = true
			break
		}
	}

	if !found {
		lines = append(lines, key+"="+newValue)
	}

	return os.WriteFile(logConfFile, []byte(strings.Join(lines, "\n")), 0644)
}

func backupTable() string {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return ""
	}

	rows := [][]string{{"Name", "Created", "Size"}}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		rows = append(rows, []string{
			strings.TrimSuffix(entry.Name(), ".tar.gz"),
			info.ModTime().In(systemZone()).Format("2006-01-02 15:04:05"),
			fmt.Sprintf("%d KB", (info.Size()+1023)/1024),
		})
	}
	if len(rows) == 1 {
		return ""
	}
	return formatColumns(rows)
}

func listNamedBackups() {
	if table := backupTable(); table != "" {
		fmt.Print(table)
		return
	}
	fmt.Printf("No exported backups in %s\n", backupDir)
}

func showAllBackups() {
	listNamedBackups()
}

func showRollbackHelp() {
	fmt.Println("rollback - Load one of the 50 most recent committed configurations")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  rollback                                Load last committed configuration (rollback 0)")
	fmt.Println("  rollback <0-49>                         Load specific rollback point")
	fmt.Println()
	fmt.Println("Available rollback points:")

	hasRollbacks := false
	for i := 0; i < 10; i++ {
		rollbackPath := fmt.Sprintf("%s/%d", rollbackDir, i)
		if info, err := os.Stat(rollbackPath); err == nil {
			modTime := info.ModTime().Format("2006-01-02 15:04:05")
			current := ""
			if i == 0 {
				current = " (current)"
			}

			comment := ""
			if commentData, err := os.ReadFile(rollbackPath + ".comment"); err == nil {
				comment = fmt.Sprintf(" \"%s\"", string(commentData))
			}

			fmt.Printf("  %-3d %s%s%s\n", i, modTime, current, comment)
			hasRollbacks = true
		}
	}

	if !hasRollbacks {
		fmt.Println("  (no rollback history)")
	} else {
		count := 0
		for i := 0; i < maxRollbacks; i++ {
			rollbackPath := fmt.Sprintf("%s/%d", rollbackDir, i)
			if _, err := os.Stat(rollbackPath); err == nil {
				count++
			}
		}
		if count > 10 {
			fmt.Printf("  ... and %d more (use 'show system commit' to see all)\n", count-10)
		}
	}

	fmt.Println()
}

func getFilename(path string) string {
	parts := strings.Split(path, "/")
	return parts[len(parts)-1]
}

func formatTraffic(bitsPerSec float64) (float64, string) {
	if bitsPerSec >= 1e9 {
		return bitsPerSec / 1e9, "Gbps"
	} else if bitsPerSec >= 1e6 {
		return bitsPerSec / 1e6, "Mbps"
	} else if bitsPerSec >= 1e3 {
		return bitsPerSec / 1e3, "Kbps"
	}
	return bitsPerSec, "bps"
}

func handleServiceSetCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: set service <ssh|snmp|telnet> ...")
		return
	}

	switch args[0] {
	case "telnet":
		setTelnetService(args[1:])

	case "ssh":
		if len(args) != 3 {
			fmt.Println("Usage: set service ssh <listen-address|password-auth|port|rate-limit|root-login> <value>")
			return
		}

		value := args[2]
		var err error
		switch args[1] {
		case "port":
			port, convErr := strconv.Atoi(value)
			if convErr != nil || port < 1 || port > 65535 {
				fmt.Printf("error: invalid port '%s' (1-65535)\n", value)
				return
			}
			err = security.SetSSHPort(port)
		case "rate-limit":
			limit, convErr := strconv.Atoi(value)
			if convErr != nil {
				fmt.Printf("error: invalid number '%s'\n", value)
				return
			}
			err = security.SetSSHRateLimit(limit)
		case "root-login", "password-auth":
			if value != "enable" && value != "disable" {
				fmt.Printf("unknown input `%s?'\n", value)
				return
			}
			switch {
			case args[1] == "root-login":
				err = security.SetRootLogin(value == "enable")
			case value == "enable":
				err = security.EnablePasswordAuth()
			default:
				err = security.DisablePasswordAuth()
			}
		case "listen-address":
			address, parseErr := netip.ParseAddr(value)
			if parseErr != nil || address.Zone() != "" {
				fmt.Printf("error: invalid listen-address '%s' (expected an IPv4 or IPv6 address)\n", value)
				return
			}
			err = security.AddListenAddress(address.String())
		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}

		if err != nil {
			fmt.Printf("error: %v\n", err)
			auditLogError(fmt.Sprintf("Failed to set service ssh %s %s: %v", args[1], value, err))
			return
		}
		auditLogInfo(fmt.Sprintf("SSH %s set to %s", args[1], value))

	case "snmp":
		if len(args) < 3 {
			fmt.Println("Usage: set service snmp <community|contact|location> <value>")
			return
		}

		value := strings.Trim(strings.Join(args[2:], " "), "\"")
		var err error
		switch args[1] {
		case "community":
			err = snmp.SetCommunity(value)
		case "location":
			err = snmp.SetLocation(value)
		case "contact":
			err = snmp.SetContact(value)
		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}

		if err != nil {
			fmt.Printf("error: %v\n", err)
			auditLogError(fmt.Sprintf("Failed to set service snmp %s: %v", args[1], err))
			return
		}
		if args[1] == "community" {
			auditLogInfo("SNMP community changed, agent enabled")
		} else {
			auditLogInfo(fmt.Sprintf("SNMP %s set to %s", args[1], value))
		}

	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func handleServiceDeleteCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: delete service <ssh|snmp|telnet> [parameter]")
		return
	}

	var err error
	switch {
	case args[0] == "telnet":
		if !deleteTelnetService(args[1:]) {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}
		return
	case args[0] == "ssh" && len(args) == 2 && args[1] == "port":
		err = security.SetSSHPort(22)
	case args[0] == "ssh" && len(args) == 2 && args[1] == "rate-limit":
		err = security.SetSSHRateLimit(security.DefaultSSHRateLimit)
	case args[0] == "ssh" && len(args) == 2 && args[1] == "root-login":
		err = security.SetRootLogin(false)
	case args[0] == "ssh" && len(args) == 2 && args[1] == "password-auth":
		err = security.EnablePasswordAuth()
	case args[0] == "ssh" && len(args) <= 3 && len(args) >= 2 && args[1] == "listen-address":
		address := ""
		if len(args) == 3 {
			address = args[2]
		}
		err = security.RemoveListenAddress(address)
	case args[0] == "ssh":
		fmt.Println("Usage: delete service ssh <listen-address [<IP>]|password-auth|port|rate-limit|root-login>")
		return
	case args[0] == "snmp" && len(args) == 1:
		err = snmp.DeleteCommunity()
		if err == nil {
			err = snmp.SetLocation("")
		}
		if err == nil {
			err = snmp.SetContact("")
		}
	case args[0] == "snmp" && len(args) == 2 && args[1] == "community":
		err = snmp.DeleteCommunity()
	case args[0] == "snmp" && len(args) == 2 && args[1] == "location":
		err = snmp.SetLocation("")
	case args[0] == "snmp" && len(args) == 2 && args[1] == "contact":
		err = snmp.SetContact("")
	case args[0] == "snmp":
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		return
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
		return
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
		auditLogError(fmt.Sprintf("Failed to delete service %s: %v", strings.Join(args, " "), err))
		return
	}
	auditLogInfo("Reset service " + strings.Join(args, " ") + " to its default")
}

func handleServiceShowCommands(args []string) {
	switch {
	case len(args) == 0:
		sshConfig, _ := security.GetSSHConfig()
		fmt.Print(sshConfig)
		fmt.Print(security.TelnetStatus())
		fmt.Print(snmp.Status())
	case args[0] == "telnet" && len(args) == 1:
		fmt.Print(security.TelnetStatus())
	case args[0] == "ssh" && len(args) == 1:
		sshConfig, err := security.GetSSHConfig()
		if err != nil {
			fmt.Printf("error: %v\n", err)
			return
		}
		fmt.Print(sshConfig)
	case args[0] == "snmp" && len(args) == 1:
		fmt.Print(snmp.Status())
	case args[0] == "snmp" && len(args) == 2 && args[1] == "statistics":
		stats, err := snmp.Statistics()
		if err != nil {
			fmt.Printf("error: %v\n", err)
			return
		}
		fmt.Print(stats)
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}
