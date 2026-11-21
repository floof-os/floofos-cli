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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/readline"
	"github.com/floof-os/floofos-cli/internal/security"
	"github.com/floof-os/floofos-cli/internal/snmp"
	"github.com/floof-os/floofos-cli/internal/system"
	ui "github.com/gizak/termui/v3"
	"github.com/gizak/termui/v3/widgets"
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
}

type UserDatabase struct {
	Users []User `json:"users"`
}

type InterfaceStats struct {
	RxBytes       uint64
	TxBytes       uint64
	RxPackets     uint64
	TxPackets     uint64
	Drops         uint64
	Errors        uint64
	LinkSpeedGbps float64
}

const (
	usersFile       = "/etc/floofctl/users.json"
	configDir       = "/etc/floofctl"
	auditLog        = "/var/log/floofctl/audit.log"
	logConfFile     = "/etc/floofctl/log.conf"
	bgpSyslogRule   = "/etc/rsyslog.d/49-floofos-bgp.conf"
	tailVppFile     = "/etc/vpp/config/tail.vpp"
	wireguardKeyDir = "/etc/floofos-config/wireguard"
)

var pendingTailCommands = make(map[string]bool)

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
		"edit",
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
		"linux-cp",
		"debug",
		"dump",
	},
	"edit": {
		"bgp",
	},
	"edit bgp": {
		"raw",
	},
	"commit": {
		"check",
		"comment",
		"confirmed",
	},
	"show running-config": {
		"all",
	},
	"show": {
		"backups",
		"bgp",
		"compare",
		"protocol",
		"resource",
		"running-config",
		"service",
		"system",
		"traffic",
		"users",
		"security",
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
	"show bfd":           {},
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
		"last",
		"user",
		"config",
		"commit",
		"today",
	},
	"show system logging last": {},
	"show system logging user": {},
	"show bgp": {
		"summary",
		"peer",
		"neighbor",
		"logging",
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
	"show security": {
		"firewall",
		"fail2ban",
	},
	"show security firewall": {
		"status",
		"rules",
		"counters",
	},
	"show service": {
		"ssh",
		"snmp",
	},
	"show service snmp": {
		"status",
		"config",
		"statistics",
	},
	"show security fail2ban": {
		"status",
		"banned",
	},
	"show snmp": {
		"status",
		"config",
		"statistics",
	},
	"set": {
		"hostname",
		"all",
		"bgp",
		"system",
		"security",
		"service",
		"interface",
		"ip",
		"ip6",
		"logging",
	},
	"set service": {
		"ssh",
		"snmp",
	},
	"set service ssh": {
		"port",
		"root-login",
		"password-auth",
		"listen-address",
		"key",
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
		"enable",
		"disable",
		"community",
		"location",
		"contact",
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
	"set all": {
		"logging",
	},
	"set all logging": {
		"enable",
		"disable",
	},
	"set system": {
		"time-zone",
		"ntp",
		"clock",
		"logging",
	},
	"set system time-zone": {},
	"set system logging": {
		"enable",
		"disable",
	},
	"set bgp": {
		"asn",
		"router-id",
		"prefixes",
		"local-communities",
		"origin-communities",
		"prefix-communities",
		"authorized-providers",
		"blocklist",
		"blocklist-urls",
		"blocklist-files",
		"bogon-asns",
		"transit-asns",
		"rtr-server",
		"irr-server",
		"irr-query-timeout",
		"bgpq-args",
		"peeringdb-api-key",
		"peeringdb-url",
		"peeringdb-query-timeout",
		"peeringdb-cache",
		"accept-default",
		"default-route",
		"merge-paths",
		"keep-filtered",
		"rpki-enable",
		"blackhole-bogon-asns",
		"no-announce",
		"no-accept",
		"stun",
		"source4",
		"source6",
		"confederation",
		"raw-config",
		"bogons4",
		"bogons6",
		"system",
		"policy",
		"peer",
		"logging",
	},
	"set bgp logging": {
		"enable",
		"disable",
	},
	"set bgp system": {
		"kernel",
		"mrt",
		"optimizer",
	},
	"set bgp system kernel": {
		"learn",
		"export",
		"table",
		"scan-time",
		"reject-connected",
		"accept4",
		"accept6",
		"reject4",
		"reject6",
		"statics",
		"srd-communities",
	},
	"set bgp system optimizer": {
		"targets",
		"latency-threshold",
		"packet-loss-threshold",
		"modifier",
		"probe-count",
		"probe-timeout",
		"probe-interval",
		"cache-size",
		"probe-udp",
		"exit-on-cache-full",
	},
	"set bgp policy": {
		"<policy-name>",
	},
	"set bgp peer": {
		"<peer-name>",
	},
	"delete bgp peer": {
		"<peer-name>",
	},
	"delete bgp policy": {
		"<policy-name>",
	},
	"set security": {
		"firewall",
		"fail2ban",
		"rate-limit",
	},
	"set security firewall": {
		"enable",
		"disable",
		"rule",
	},
	"set security firewall rule": {
		"<name>",
	},
	"set security fail2ban": {
		"enable",
		"disable",
		"maxretry",
		"bantime",
		"jail",
	},
	"set security rate-limit": {
		"ssh",
	},
	"set snmp": {
		"enable",
		"disable",
		"community",
		"location",
		"contact",
		"polling-interval",
	},
	"create": {
		"user",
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
	"create user": {
		"password",
	},
	"delete user": {},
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
		"user",
		"hostname",
		"system",
		"security",
		"service",
		"loopback",
		"bridge-domain",
		"bond",
		"vxlan",
		"gre",
		"tap",
		"vhost-user",
		"memif",
		"sub-interface",
		"wireguard",
		"bgp",
	},
	"delete bgp": {
		"asn",
		"router-id",
		"prefixes",
		"local-communities",
		"origin-communities",
		"prefix-communities",
		"authorized-providers",
		"blocklist",
		"blocklist-urls",
		"blocklist-files",
		"bogon-asns",
		"transit-asns",
		"bogons4",
		"bogons6",
		"rtr-server",
		"irr-server",
		"irr-query-timeout",
		"bgpq-args",
		"peeringdb-api-key",
		"peeringdb-url",
		"peeringdb-query-timeout",
		"peeringdb-cache",
		"accept-default",
		"default-route",
		"merge-paths",
		"keep-filtered",
		"rpki-enable",
		"blackhole-bogon-asns",
		"no-announce",
		"no-accept",
		"stun",
		"source4",
		"source6",
		"confederation",
		"raw-config",
		"system",
		"policy",
		"peer",
	},
	"delete bgp system": {
		"kernel",
		"optimizer",
		"mrt",
	},
	"delete bgp system kernel": {
		"learn",
		"export",
		"table",
		"scan-time",
		"reject-connected",
		"accept4",
		"accept6",
		"reject4",
		"reject6",
		"statics",
		"srd-communities",
	},
	"delete bgp system optimizer": {
		"targets",
		"latency-threshold",
		"packet-loss-threshold",
		"modifier",
		"probe-count",
		"probe-timeout",
		"probe-interval",
		"cache-size",
		"probe-udp",
		"exit-on-cache-full",
	},
	"delete wireguard": {
		"keypair",
	},
	"delete wireguard keypair": {
		"<name>",
	},
	"delete loopback":      {},
	"delete bridge-domain": {},
	"delete bond":          {},
	"delete vxlan":         {},
	"delete gre":           {},
	"delete tap":           {},
	"delete vhost-user":    {},
	"delete memif":         {},
	"delete hostname":      {},
	"delete system": {
		"time-zone",
		"logging",
	},
	"delete security": {
		"firewall",
	},
	"delete security firewall": {
		"rule",
	},
	"delete service": {
		"ssh",
		"snmp",
	},
	"delete service ssh": {
		"port",
		"root-login",
		"password-auth",
		"listen-address",
		"key",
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

var loginUsername = ""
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

func hashPassword(plain string) string {
	for _, attempt := range [][]string{
		{"openssl", "passwd", "-6", "-stdin"},
		{"mkpasswd", "-m", "sha-512", "-s"},
	} {
		cmd := exec.Command(attempt[0], attempt[1:]...)
		cmd.Stdin = strings.NewReader(plain + "\n")
		output, err := cmd.Output()
		if err != nil {
			continue
		}
		if hash := strings.TrimSpace(string(output)); hash != "" {
			return hash
		}
	}
	return "******"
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
	data, err := os.ReadFile("/etc/shadow")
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

func redactPassword(command string) string {
	if strings.Contains(command, "password") {
		parts := strings.Fields(command)
		for i, part := range parts {
			if part == "password" && i+1 < len(parts) {
				if isPasswordHash(parts[i+1]) {
					continue
				}
				parts[i+1] = hashPassword(strings.Trim(parts[i+1], "\""))
			}
		}
		return strings.Join(parts, " ")
	}
	return command
}

func main() {
	cliSession := "0"
	loginUser := ""
	sshClient := ""
	confirmRollback := false

	args := []string{}
	for _, arg := range os.Args[1:] {
		if arg == "--confirm-rollback" {
			confirmRollback = true
		} else if strings.HasPrefix(arg, "--cli-session=") {
			cliSession = strings.TrimPrefix(arg, "--cli-session=")
		} else if strings.HasPrefix(arg, "--login-user=") {
			loginUser = strings.TrimPrefix(arg, "--login-user=")
		} else if strings.HasPrefix(arg, "--ssh-client=") {
			sshClient = strings.TrimPrefix(arg, "--ssh-client=")
		} else {
			args = append(args, arg)
		}
	}
	os.Args = append([]string{os.Args[0]}, args...)
	loginUsername = loginUser

	if err := initAuditLog(); err != nil {
		fmt.Printf("Warning: Could not initialize audit log: %v\n", err)
	}

	loadHostname()

	var err error
	currentUser, err = getCurrentUserInfo()
	if err != nil && !confirmRollback {
		fmt.Printf("Warning: Could not load user info: %v\n", err)
		auditLogWarn(fmt.Sprintf("Failed to load user info: %v", err))
	} else if err == nil && !confirmRollback {
		auditLogInfo("Logged in")
	}

	if currentUser == nil {
		currentUser = &User{Username: promptUsername(), Privilege: PrivilegeAdmin}
	}

	if confirmRollback {
		currentMode = ConfigurationMode
		runCommitConfirmRollback()
		return
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		for range sigChan {
		}
	}()

	if cliSession != "1" {
		floofVersion := "FloofOS-1.0"
		if versionData, err := os.ReadFile("/etc/floofos-version"); err == nil {
			floofVersion = strings.TrimSpace(string(versionData))
		}

		fmt.Println("   ______          ___ ____  ____")
		fmt.Println("  / __/ /__  ___  / _// __ \\/ __/")
		fmt.Println(" / _// / _ \\/ _ \\/ _// /_/ /\\ \\  ")
		fmt.Println("/_/ /_/\\___/\\___/_/  \\____/___/  ")
		fmt.Printf("--- %s  https://floofos.io\n", floofVersion)

		if loginUser == "" {
			loginUser = os.Getenv("USER")
		}
		if loginUser == "" {
			loginUser = "unknown"
		}

		var loginMethod string
		if sshClient != "" {
			parts := strings.Split(sshClient, " ")
			if len(parts) >= 1 {
				loginMethod = fmt.Sprintf("SSH from %s", parts[0])
			} else {
				loginMethod = "SSH"
			}
		} else {
			loginMethod = "Console"
		}

		lastLoginCmd := exec.Command("bash", "-c", fmt.Sprintf("last -1 %s 2>/dev/null | head -1 | awk '{print $4, $5, $6, $7}'", loginUser))
		lastLoginOutput, _ := lastLoginCmd.Output()
		lastLogin := strings.TrimSpace(string(lastLoginOutput))
		if lastLogin == "" || strings.Contains(lastLogin, "Never") || strings.Contains(lastLogin, "wtmp") || strings.Contains(lastLogin, "still") {
			lastLoginCmd2 := exec.Command("bash", "-c", fmt.Sprintf("lastlog -u %s 2>/dev/null | tail -1 | awk '{print $4, $5, $6, $7}'", loginUser))
			lastLoginOutput2, _ := lastLoginCmd2.Output()
			lastLogin = strings.TrimSpace(string(lastLoginOutput2))
			if lastLogin == "" || strings.Contains(lastLogin, "Never") {
				lastLogin = "First login"
			}
		}

		fmt.Printf("Welcome %s (%s) Last login: %s\n", loginUser, loginMethod, lastLogin)
	}

	if err := system.RunFirstBootSetup(); err != nil {
		fmt.Printf("Warning: First boot setup error: %v\n", err)
	}

	if useInstantHelp {
		runWithInstantHelp()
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

		auditLogCmd(redactPassword(input))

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
		if err != nil {
			if err.Error() == "EOF" {
				fmt.Println()
				break
			}
			continue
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

		auditLogCmd(redactPassword(input))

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
	if configSession.Count() > 0 || hasUnsavedChanges {
		fmt.Printf("You have %d uncommitted changes. Commit before exit? (Y/N/Cancel): ", configSession.Count())

		reader := bufio.NewReader(os.Stdin)
		response, _ := reader.ReadString('\n')

		switch strings.ToUpper(strings.TrimSpace(response)) {
		case "Y", "YES":
			fmt.Println("Committing configuration...")
			executeFloofOS("commit")
			if configSession.Count() > 0 {
				fmt.Println("Commit failed, staying in configuration mode")
				return
			}
		case "N", "NO":
			configSession.Discard()
			hasUnsavedChanges = false
			fmt.Println("Configuration changes discarded")
		default:
			fmt.Println("Cancelled. Staying in configuration mode")
			return
		}
	}

	currentMode = OperationalMode
	auditLogInfo("Exited configuration mode")
	fmt.Println("Exiting configuration mode")
}

func requestSessionExit() bool {
	if configSession.Count() > 0 || hasUnsavedChanges {
		fmt.Printf("You have %d uncommitted changes. Exit anyway? (Y/N): ", configSession.Count())
		reader := bufio.NewReader(os.Stdin)
		response, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToUpper(response)) != "Y" {
			fmt.Println("Cancelled")
			return false
		}
	}

	auditLogInfo("Logged out")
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
			fmt.Println("Error: Enter configuration mode first")
			return false
		}
		if currentUser != nil && currentUser.Privilege < PrivilegeAdmin {
			fmt.Println("Error: Admin privilege required")
			return false
		}
		err := system.RunInstall()
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		}
		return true
	}

	if cmd == "system" && len(args) >= 2 && args[1] == "reboot" {
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return false
		}
		fmt.Print("Reboot system? (Y/N): ")
		reader := bufio.NewReader(os.Stdin)
		response, _ := reader.ReadString('\n')
		response = strings.TrimSpace(strings.ToUpper(response))
		if response == "Y" || response == "YES" {
			fmt.Println("Rebooting...")
			exec.Command("systemctl", "reboot").Run()
		}
		return false
	}

	if currentMode == OperationalMode && cmd != "show" && cmd != "configure" && cmd != "help" && cmd != "ping" && cmd != "traceroute" && cmd != "system" && cmd != "start" && cmd != "clear" {
		fmt.Println("Error: Only 'show' commands allowed in operational mode")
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

	line := strings.Join(args, " ")

	if cmd == "system" || (len(args) >= 3 && args[0] == "set" && args[1] == "system") || (len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "time") {
		handleSystemCommandsInstantHelp(line)
		return false
	}

	if cmd == "dns" && len(args) >= 2 && args[1] == "name-server" {
		handleDNSCommand(args)
		return false
	}

	if isIpRouteCommand(args) {
		handleIpRouteCommand(args)
		return false
	}

	if isMplsCommand(args) {
		handleMplsCommand(args)
		return false
	}

	if isSrv6Command(args) {
		handleSrv6Command(args)
		return false
	}

	if isWireguardCommand(args) {
		handleWireguardCommand(args)
		return false
	}

	if isGreCommand(args) {
		handleGreCommand(args)
		return false
	}

	if isIpsecCommand(args) {
		handleIpsecCommand(args)
		return false
	}

	if isIpipCommand(args) {
		handleIpipCommand(args)
		return false
	}

	if isIkev2Command(args) {
		handleIkev2Command(args)
		return false
	}

	if isL3xcCommand(args) {
		handleL3xcCommand(args)
		return false
	}

	if isL2Command(args) {
		handleL2Command(args)
		return false
	}

	if isQosCommand(args) {
		handleQosCommand(args)
		return false
	}

	if isPolicerCommand(args) {
		handlePolicerCommand(args)
		return false
	}

	if len(args) >= 3 && args[0] == "set" && args[1] == "bgp" && args[2] == "logging" {
		if len(args) == 4 && args[3] == "enable" {
			setLogBGPEnable()
		} else if len(args) == 4 && args[3] == "disable" {
			setLogBGPDisable()
		} else {
			fmt.Println("Usage: set bgp logging <enable|disable>")
		}
		return false
	}

	if isBGPCommand(args) {
		handleBGPCommand(args)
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

	if len(words) > 1 && !commandAllowedInCurrentMode(words[0]) {
		return nil
	}

	var rootKey string
	if currentMode == OperationalMode {
		rootKey = "_root_op"
	} else {
		rootKey = "_root_config"
	}

	if len(words) == 0 {
		return completionTree[rootKey]
	}

	var contextKey string
	var prefix string
	var prefixWords []string

	if len(words) == 1 {
		contextKey = rootKey
		prefix = words[0]
		prefixWords = []string{}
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
			} else {
				return nil
			}
		}
	}

	candidates, exists := completionTree[contextKey]
	if !exists {
		return nil
	}

	if contextKey == "set bgp peer" || contextKey == "delete bgp peer" {
		peerNames := getBGPPeerNames()
		if len(peerNames) > 0 {
			candidates = append(peerNames, "<peer-name>")
		}
	}

	if contextKey == "show bgp peer" || contextKey == "clear bgp peer" {
		peerNames := getBGPPeerNames()
		if len(peerNames) > 0 {
			candidates = append(peerNames, "<peer-name>")
		}
	}

	if contextKey == "set system time-zone" && len(words) == 4 {
		return prefixMatches(prefixWords, timezoneCompletions(prefix), prefix)
	}

	if contextKey == "delete user" && len(words) == 3 {
		candidates = listCLIUsernames()
	}

	if contextKey == "show system logging user" && len(words) == 5 {
		candidates = listAuditLogUsernames()
	}

	if len(words) >= 6 && words[0] == "create" && words[1] == "user" && words[3] == "password" {
		candidates = []string{"ssh-key"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "show" && words[1] == "bgp" && words[2] == "peer" {
		candidates = []string{"summary", "advertised-routes", "received-routes", "rejected-routes"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "clear" && words[1] == "bgp" && words[2] == "peer" {
		candidates = []string{"soft", "hard"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if contextKey == "set bgp policy" || contextKey == "delete bgp policy" {
		policyNames := getBGPPolicyNames()
		if len(policyNames) > 0 {
			candidates = append(policyNames, "<policy-name>")
		}
	}

	if len(words) >= 5 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" {
		peerOptions := []string{
			"remote-as", "neighbor", "description", "policy", "tags", "shutdown",
			"session", "route", "filter", "community", "capability", "limit",
			"security", "role", "hook", "prefixes", "as-set",
		}
		candidates = peerOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" {
		policyOptions := []string{
			"route", "filter", "community", "capability", "limit",
			"security", "role", "hook", "session",
		}
		candidates = policyOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" {
		peerDeleteOptions := []string{
			"remote-as", "neighbor", "description", "policy", "tags", "shutdown",
			"session", "route", "filter", "community", "limit", "capability", "security", "role", "hook",
			"password", "listen4", "listen6", "local-port", "neighbor-port", "multihop", "passive", "direct", "bfd", "session-global",
			"local-pref", "local-pref4", "local-pref6", "default-local-pref",
			"prepends", "prepend-path", "clear-path", "transit-lock",
			"announce", "dont-announce", "only-announce", "prefixes",
			"announce-default", "announce-originated", "announce-all",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"import-next-hop", "export-next-hop", "set-local-pref",
			"add-on-import", "add-on-export", "remove-private-asns", "prefer-older-routes",
			"filter-rpki", "filter-irr", "filter-bogon-routes", "filter-bogon-asns",
			"filter-transit-asns", "filter-as-set", "filter-blocklist", "filter-prefix-length",
			"filter-max-prefix", "filter-never-via-route-servers", "filter-aspa",
			"strict-rpki", "irr-accept-child-prefixes",
			"dont-receive", "only-receive",
			"remove-communities", "remove-all-communities", "prefix-communities",
			"interpret-communities", "allow-blackhole-community", "blackhole-in", "blackhole-out",
			"as-prefs", "community-prefs",
			"import-limit4", "import-limit6", "import-limit-violation",
			"receive-limit4", "receive-limit6", "receive-limit-violation",
			"export-limit4", "export-limit6", "export-limit-violation",
			"auto-import-limits",
			"allow-local-as", "add-path-tx", "add-path-rx", "mp-unicast-46",
			"advertise-hostname", "disable-after-error", "honor-graceful-shutdown",
			"auto-as-set", "auto-as-set-members",
			"enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security",
			"rr-client", "rs-client", "confederation-member", "require-roles", "role",
			"as-set", "as-set-members",
			"pre-import-filter", "post-import-filter", "pre-import-accept", "pre-export", "pre-export-final",
		}
		candidates = peerDeleteOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 5 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" {
		policyDeleteOptions := []string{
			"session", "route", "filter", "community", "limit", "capability", "security", "role", "hook",
			"local-pref", "local-pref4", "local-pref6", "default-local-pref",
			"prepends", "prepend-path", "clear-path", "transit-lock",
			"announce", "dont-announce", "only-announce",
			"announce-default", "announce-originated", "announce-all",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"add-on-import", "add-on-export", "remove-private-asns", "prefer-older-routes",
			"filter-rpki", "filter-irr", "filter-bogon-routes", "filter-bogon-asns",
			"filter-transit-asns", "filter-as-set", "filter-blocklist", "filter-prefix-length",
			"filter-max-prefix", "filter-never-via-route-servers", "filter-aspa",
			"strict-rpki", "irr-accept-child-prefixes", "prefixes",
			"dont-receive", "only-receive",
			"remove-communities", "remove-all-communities", "prefix-communities",
			"interpret-communities", "allow-blackhole-community", "blackhole-in", "blackhole-out",
			"as-prefs", "community-prefs",
			"import-limit4", "import-limit6", "import-limit-violation",
			"receive-limit4", "receive-limit6", "receive-limit-violation",
			"export-limit4", "export-limit6", "export-limit-violation",
			"auto-import-limits",
			"allow-local-as", "add-path-tx", "add-path-rx", "mp-unicast-46",
			"advertise-hostname", "disable-after-error", "honor-graceful-shutdown",
			"auto-as-set", "auto-as-set-members",
			"enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security",
			"rr-client", "rs-client", "confederation-member", "require-roles",
			"pre-import-filter", "post-import-filter", "pre-import-accept", "pre-export", "pre-export-final",
		}
		candidates = policyDeleteOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 4 && words[0] == "delete" && words[1] == "bgp" {
		switch words[2] {
		case "prefixes":
			if bgpConfig != nil && len(bgpConfig.Global.Prefixes) > 0 {
				candidates = bgpConfig.Global.Prefixes
				prefix = ""
			}
		case "local-communities":
			if bgpConfig != nil && len(bgpConfig.Global.LocalCommunities) > 0 {
				candidates = bgpConfig.Global.LocalCommunities
				prefix = ""
			}
		case "origin-communities":
			if bgpConfig != nil && len(bgpConfig.Global.OriginCommunities) > 0 {
				candidates = bgpConfig.Global.OriginCommunities
				prefix = ""
			}
		case "blocklist":
			if bgpConfig != nil && len(bgpConfig.Global.Blocklist) > 0 {
				candidates = bgpConfig.Global.Blocklist
				prefix = ""
			}
		case "blocklist-urls":
			if bgpConfig != nil && len(bgpConfig.Global.BlocklistURLs) > 0 {
				candidates = bgpConfig.Global.BlocklistURLs
				prefix = ""
			}
		case "blocklist-files":
			if bgpConfig != nil && len(bgpConfig.Global.BlocklistFiles) > 0 {
				candidates = bgpConfig.Global.BlocklistFiles
				prefix = ""
			}
		case "bogons4":
			if bgpConfig != nil && len(bgpConfig.Global.Bogons4) > 0 {
				candidates = bgpConfig.Global.Bogons4
				prefix = ""
			}
		case "bogons6":
			if bgpConfig != nil && len(bgpConfig.Global.Bogons6) > 0 {
				candidates = bgpConfig.Global.Bogons6
				prefix = ""
			}
		case "bogon-asns":
			if bgpConfig != nil && len(bgpConfig.Global.BogonASNs) > 0 {
				candidates = bgpConfig.Global.BogonASNs
				prefix = ""
			}
		case "transit-asns":
			if bgpConfig != nil && len(bgpConfig.Global.TransitASNs) > 0 {
				candidates = make([]string, len(bgpConfig.Global.TransitASNs))
				for i, asn := range bgpConfig.Global.TransitASNs {
					candidates[i] = strconv.Itoa(asn)
				}
				prefix = ""
			}
		case "prefix-communities":
			if bgpConfig != nil && len(bgpConfig.Global.PrefixCommunities) > 0 {
				candidates = make([]string, 0, len(bgpConfig.Global.PrefixCommunities))
				for k := range bgpConfig.Global.PrefixCommunities {
					candidates = append(candidates, k)
				}
				prefix = ""
			}
		case "authorized-providers":
			if bgpConfig != nil && len(bgpConfig.Global.AuthorizedProviders) > 0 {
				candidates = make([]string, 0, len(bgpConfig.Global.AuthorizedProviders))
				for k := range bgpConfig.Global.AuthorizedProviders {
					candidates = append(candidates, k)
				}
				prefix = ""
			}
		case "peer":
			if names := getBGPPeerNames(); len(names) > 0 {
				candidates = names
				prefix = ""
			}
		case "policy":
			if names := getBGPPolicyNames(); len(names) > 0 {
				candidates = names
				prefix = ""
			}
		}
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "session" {
		sessionOptions := []string{
			"bfd", "direct", "listen4", "listen6", "local-port",
			"multihop", "neighbor-port", "passive", "password", "session-global",
		}
		candidates = sessionOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "route" {
		routeOptions := []string{
			"allow-local-as", "announce-all", "announce-default", "announce-originated",
			"as-prefs", "clear-path", "default-local-pref",
			"export-next-hop", "import-next-hop", "local-pref", "local-pref4", "local-pref6",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"prefer-older-routes", "prepend-path", "prepends",
			"remove-private-asns", "set-local-pref", "transit-lock",
		}
		candidates = routeOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "filter" {
		filterOptions := []string{
			"as-set", "as-set-members", "dont-announce", "dont-receive",
			"filter-aspa", "filter-as-set", "filter-blocklist", "filter-bogon-asns",
			"filter-bogon-routes", "filter-irr", "filter-max-prefix",
			"filter-never-via-route-servers", "filter-prefix-length", "filter-rpki",
			"filter-transit-asns", "irr-accept-child-prefixes",
			"only-announce", "only-receive", "prefixes", "strict-rpki",
		}
		candidates = filterOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "community" {
		communityOptions := []string{
			"add-on-export", "add-on-import", "allow-blackhole-community", "announce",
			"blackhole-in", "blackhole-out", "community-prefs",
			"interpret-communities", "prefix-communities",
			"remove-all-communities", "remove-communities",
		}
		candidates = communityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "limit" {
		limitOptions := []string{
			"auto-as-set", "auto-as-set-members", "auto-import-limits",
			"export-limit4", "export-limit6", "export-limit-violation",
			"import-limit4", "import-limit6", "import-limit-violation",
			"receive-limit4", "receive-limit6", "receive-limit-violation",
		}
		candidates = limitOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "capability" {
		capabilityOptions := []string{
			"add-path-rx", "add-path-tx", "advertise-hostname",
			"disable-after-error", "honor-graceful-shutdown", "mp-unicast-46",
		}
		candidates = capabilityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "security" {
		securityOptions := []string{
			"enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security",
		}
		candidates = securityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "role" {
		roleOptions := []string{
			"confederation-member", "require-roles", "role",
			"route-reflector", "route-server",
		}
		candidates = roleOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" && words[4] == "hook" {
		hookOptions := []string{
			"post-import-filter", "pre-export", "pre-export-final",
			"pre-import-accept", "pre-import-filter", "session-global",
		}
		candidates = hookOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "route" {
		routeOptions := []string{
			"allow-local-as", "announce-all", "announce-default", "announce-originated",
			"as-prefs", "clear-path", "default-local-pref",
			"local-pref", "local-pref4", "local-pref6",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"prefer-older-routes", "prepend-path", "prepends",
			"remove-private-asns", "transit-lock",
		}
		candidates = routeOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "filter" {
		filterOptions := []string{
			"as-set", "as-set-members", "dont-announce", "dont-receive",
			"filter-aspa", "filter-as-set", "filter-blocklist", "filter-bogon-asns",
			"filter-bogon-routes", "filter-irr", "filter-max-prefix",
			"filter-never-via-route-servers", "filter-prefix-length", "filter-rpki",
			"filter-transit-asns", "irr-accept-child-prefixes",
			"only-announce", "only-receive", "prefixes", "strict-rpki",
		}
		candidates = filterOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "community" {
		communityOptions := []string{
			"add-on-export", "add-on-import", "allow-blackhole-community", "announce",
			"blackhole-in", "blackhole-out", "community-prefs",
			"interpret-communities", "prefix-communities",
			"remove-all-communities", "remove-communities",
		}
		candidates = communityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "limit" {
		limitOptions := []string{
			"auto-as-set", "auto-as-set-members", "auto-import-limits",
			"export-limit4", "export-limit6", "export-limit-violation",
			"import-limit4", "import-limit6", "import-limit-violation",
			"receive-limit4", "receive-limit6", "receive-limit-violation",
		}
		candidates = limitOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "capability" {
		capabilityOptions := []string{
			"add-path-rx", "add-path-tx", "advertise-hostname",
			"disable-after-error", "honor-graceful-shutdown", "mp-unicast-46",
		}
		candidates = capabilityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "security" {
		securityOptions := []string{
			"enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security",
		}
		candidates = securityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "role" {
		roleOptions := []string{
			"confederation-member", "require-roles", "role",
			"route-reflector", "route-server",
		}
		candidates = roleOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" && words[4] == "hook" {
		hookOptions := []string{
			"post-import-filter", "pre-export", "pre-export-final",
			"pre-import-accept", "pre-import-filter", "session-global",
		}
		candidates = hookOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" {
		peerName := words[3]
		option := words[4]
		if bgpConfig != nil {
			if peer, ok := bgpConfig.Peers[peerName]; ok {
				var valueCandidates []string
				switch option {
				case "neighbor":
					valueCandidates = peer.Neighbors
				case "tags":
					valueCandidates = peer.Tags
				case "announce":
					valueCandidates = peer.Announce
				case "dont-announce":
					valueCandidates = peer.DontAnnounce
				case "only-announce":
					valueCandidates = peer.OnlyAnnounce
				case "dont-receive":
					valueCandidates = peer.DontReceive
				case "only-receive":
					valueCandidates = peer.OnlyReceive
				case "prefixes":
					valueCandidates = peer.Prefixes
				case "add-on-import":
					valueCandidates = peer.AddOnImport
				case "add-on-export":
					valueCandidates = peer.AddOnExport
				case "remove-communities":
					valueCandidates = peer.RemoveCommunities
				case "transit-lock":
					valueCandidates = peer.TransitLock
				case "as-set-members":
					valueCandidates = make([]string, len(peer.ASSetMembers))
					for i, v := range peer.ASSetMembers {
						valueCandidates[i] = strconv.Itoa(v)
					}
				case "prepend-path":
					valueCandidates = make([]string, len(peer.PrependPath))
					for i, v := range peer.PrependPath {
						valueCandidates[i] = strconv.Itoa(v)
					}
				case "as-prefs":
					valueCandidates = make([]string, 0, len(peer.ASPrefs))
					for k := range peer.ASPrefs {
						valueCandidates = append(valueCandidates, strconv.Itoa(k))
					}
				case "prefix-communities":
					valueCandidates = make([]string, 0, len(peer.PrefixCommunities))
					for k := range peer.PrefixCommunities {
						valueCandidates = append(valueCandidates, k)
					}
				case "community-prefs":
					valueCandidates = make([]string, 0, len(peer.CommunityPrefs))
					for k := range peer.CommunityPrefs {
						valueCandidates = append(valueCandidates, k)
					}
				}
				if len(valueCandidates) > 0 {
					candidates = valueCandidates
					prefix = ""
				}
			}
		}
	}

	if len(words) == 7 && words[0] == "delete" && words[1] == "bgp" && words[2] == "peer" {
		peerName := words[3]
		group := words[4]
		subOption := words[5]
		if bgpConfig != nil {
			if peer, ok := bgpConfig.Peers[peerName]; ok {
				var valueCandidates []string
				switch group {
				case "community":
					switch subOption {
					case "add-on-import":
						valueCandidates = peer.AddOnImport
					case "add-on-export":
						valueCandidates = peer.AddOnExport
					case "announce":
						valueCandidates = peer.Announce
					case "remove-communities":
						valueCandidates = peer.RemoveCommunities
					case "prefix-communities":
						valueCandidates = make([]string, 0, len(peer.PrefixCommunities))
						for k := range peer.PrefixCommunities {
							valueCandidates = append(valueCandidates, k)
						}
					case "community-prefs":
						valueCandidates = make([]string, 0, len(peer.CommunityPrefs))
						for k := range peer.CommunityPrefs {
							valueCandidates = append(valueCandidates, k)
						}
					}
				case "filter":
					switch subOption {
					case "dont-announce":
						valueCandidates = peer.DontAnnounce
					case "only-announce":
						valueCandidates = peer.OnlyAnnounce
					case "dont-receive":
						valueCandidates = peer.DontReceive
					case "only-receive":
						valueCandidates = peer.OnlyReceive
					case "prefixes":
						valueCandidates = peer.Prefixes
					case "as-set-members":
						valueCandidates = make([]string, len(peer.ASSetMembers))
						for i, v := range peer.ASSetMembers {
							valueCandidates[i] = strconv.Itoa(v)
						}
					}
				case "route":
					switch subOption {
					case "as-prefs":
						valueCandidates = make([]string, 0, len(peer.ASPrefs))
						for k := range peer.ASPrefs {
							valueCandidates = append(valueCandidates, strconv.Itoa(k))
						}
					case "prepend-path":
						valueCandidates = make([]string, len(peer.PrependPath))
						for i, v := range peer.PrependPath {
							valueCandidates[i] = strconv.Itoa(v)
						}
					case "transit-lock":
						valueCandidates = peer.TransitLock
					}
				}
				if len(valueCandidates) > 0 {
					candidates = valueCandidates
					prefix = ""
				}
			}
		}
	}

	if len(words) == 6 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" {
		policyName := words[3]
		option := words[4]
		if bgpConfig != nil {
			if policy, ok := bgpConfig.Templates[policyName]; ok {
				var valueCandidates []string
				switch option {
				case "announce":
					valueCandidates = policy.Announce
				case "dont-announce":
					valueCandidates = policy.DontAnnounce
				case "only-announce":
					valueCandidates = policy.OnlyAnnounce
				case "dont-receive":
					valueCandidates = policy.DontReceive
				case "only-receive":
					valueCandidates = policy.OnlyReceive
				case "add-on-import":
					valueCandidates = policy.AddOnImport
				case "add-on-export":
					valueCandidates = policy.AddOnExport
				case "remove-communities":
					valueCandidates = policy.RemoveCommunities
				case "transit-lock":
					valueCandidates = policy.TransitLock
				case "prepend-path":
					valueCandidates = make([]string, len(policy.PrependPath))
					for i, v := range policy.PrependPath {
						valueCandidates[i] = strconv.Itoa(v)
					}
				case "as-prefs":
					valueCandidates = make([]string, 0, len(policy.ASPrefs))
					for k := range policy.ASPrefs {
						valueCandidates = append(valueCandidates, strconv.Itoa(k))
					}
				case "prefix-communities":
					valueCandidates = make([]string, 0, len(policy.PrefixCommunities))
					for k := range policy.PrefixCommunities {
						valueCandidates = append(valueCandidates, k)
					}
				case "community-prefs":
					valueCandidates = make([]string, 0, len(policy.CommunityPrefs))
					for k := range policy.CommunityPrefs {
						valueCandidates = append(valueCandidates, k)
					}
				}
				if len(valueCandidates) > 0 {
					candidates = valueCandidates
					prefix = ""
				}
			}
		}
	}

	if len(words) == 7 && words[0] == "delete" && words[1] == "bgp" && words[2] == "policy" {
		policyName := words[3]
		group := words[4]
		subOption := words[5]
		if bgpConfig != nil {
			if policy, ok := bgpConfig.Templates[policyName]; ok {
				var valueCandidates []string
				switch group {
				case "community":
					switch subOption {
					case "add-on-import":
						valueCandidates = policy.AddOnImport
					case "add-on-export":
						valueCandidates = policy.AddOnExport
					case "announce":
						valueCandidates = policy.Announce
					case "remove-communities":
						valueCandidates = policy.RemoveCommunities
					case "prefix-communities":
						valueCandidates = make([]string, 0, len(policy.PrefixCommunities))
						for k := range policy.PrefixCommunities {
							valueCandidates = append(valueCandidates, k)
						}
					case "community-prefs":
						valueCandidates = make([]string, 0, len(policy.CommunityPrefs))
						for k := range policy.CommunityPrefs {
							valueCandidates = append(valueCandidates, k)
						}
					}
				case "filter":
					switch subOption {
					case "dont-announce":
						valueCandidates = policy.DontAnnounce
					case "only-announce":
						valueCandidates = policy.OnlyAnnounce
					case "dont-receive":
						valueCandidates = policy.DontReceive
					case "only-receive":
						valueCandidates = policy.OnlyReceive
					case "prefixes":
						valueCandidates = policy.Prefixes
					case "as-set-members":
						valueCandidates = make([]string, len(policy.ASSetMembers))
						for i, v := range policy.ASSetMembers {
							valueCandidates[i] = strconv.Itoa(v)
						}
					}
				case "route":
					switch subOption {
					case "as-prefs":
						valueCandidates = make([]string, 0, len(policy.ASPrefs))
						for k := range policy.ASPrefs {
							valueCandidates = append(valueCandidates, strconv.Itoa(k))
						}
					case "prepend-path":
						valueCandidates = make([]string, len(policy.PrependPath))
						for i, v := range policy.PrependPath {
							valueCandidates[i] = strconv.Itoa(v)
						}
					case "transit-lock":
						valueCandidates = policy.TransitLock
					}
				}
				if len(valueCandidates) > 0 {
					candidates = valueCandidates
					prefix = ""
				}
			}
		}
	}

	if len(words) >= 4 && words[0] == "delete" && words[1] == "bgp" && words[2] == "system" {
		if bgpConfig != nil {
			switch words[3] {
			case "kernel":
				if len(words) == 6 && bgpConfig.Global.Kernel != nil {
					k := bgpConfig.Global.Kernel
					var valueCandidates []string
					switch words[4] {
					case "statics":
						valueCandidates = make([]string, 0, len(k.Statics))
						for key := range k.Statics {
							valueCandidates = append(valueCandidates, key)
						}
					case "accept4":
						valueCandidates = k.Accept4
					case "accept6":
						valueCandidates = k.Accept6
					case "reject4":
						valueCandidates = k.Reject4
					case "reject6":
						valueCandidates = k.Reject6
					case "srd-communities":
						valueCandidates = k.SRDCommunities
					}
					if len(valueCandidates) > 0 {
						candidates = valueCandidates
						prefix = ""
					}
				}
			case "optimizer":
				if len(words) == 6 && words[4] == "targets" && bgpConfig.Global.Optimizer != nil {
					if len(bgpConfig.Global.Optimizer.Targets) > 0 {
						candidates = bgpConfig.Global.Optimizer.Targets
						prefix = ""
					}
				}
			case "mrt":
				if len(words) == 5 && bgpConfig.Global.MRT != nil {
					mrtNames := make([]string, 0, len(bgpConfig.Global.MRT))
					for name := range bgpConfig.Global.MRT {
						mrtNames = append(mrtNames, name)
					}
					if len(mrtNames) > 0 {
						candidates = mrtNames
						prefix = ""
					}
				}
			}
		}
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "session" {
		sessionOptions := []string{
			"bfd", "direct", "listen4", "listen6", "local-port",
			"multihop", "neighbor-port", "passive", "password", "session-global",
		}
		candidates = sessionOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "route" {
		routeOptions := []string{
			"allow-local-as", "announce-all", "announce-default", "announce-originated",
			"as-prefs", "clear-path", "default-local-pref",
			"export-next-hop", "import-next-hop", "local-pref", "local-pref4", "local-pref6",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"prefer-older-routes", "prepend-path", "prepends",
			"remove-private-asns", "set-local-pref", "transit-lock",
		}
		candidates = routeOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "filter" {
		filterOptions := []string{
			"as-set", "as-set-members", "dont-announce", "dont-receive",
			"filter-aspa", "filter-as-set", "filter-blocklist", "filter-bogon-asns",
			"filter-bogon-routes", "filter-irr", "filter-max-prefix",
			"filter-never-via-route-servers", "filter-prefix-length", "filter-rpki",
			"filter-transit-asns", "irr-accept-child-prefixes",
			"only-announce", "only-receive", "prefixes", "strict-rpki",
		}
		candidates = filterOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "community" {
		communityOptions := []string{
			"add-on-export", "add-on-import", "allow-blackhole-community", "announce",
			"blackhole-in", "blackhole-out", "community-prefs",
			"interpret-communities", "prefix-communities",
			"remove-all-communities", "remove-communities",
		}
		candidates = communityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "limit" {
		limitOptions := []string{
			"auto-as-set", "auto-as-set-members", "auto-import-limits",
			"export-limit4", "export-limit6", "export-limit-violation",
			"import-limit4", "import-limit6", "import-limit-violation",
			"receive-limit4", "receive-limit6", "receive-limit-violation",
		}
		candidates = limitOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "capability" {
		capabilityOptions := []string{
			"add-path-rx", "add-path-tx", "advertise-hostname",
			"disable-after-error", "honor-graceful-shutdown", "mp-unicast-46",
		}
		candidates = capabilityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "security" {
		securityOptions := []string{
			"enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security",
		}
		candidates = securityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "role" {
		roleOptions := []string{
			"confederation-member", "require-roles", "role",
			"route-reflector", "route-server",
		}
		candidates = roleOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "peer" && words[4] == "hook" {
		hookOptions := []string{
			"post-import-filter", "pre-export", "pre-export-final",
			"pre-import-accept", "pre-import-filter", "session-global",
		}
		candidates = hookOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "route" {
		routeOptions := []string{
			"allow-local-as", "announce-all", "announce-default", "announce-originated",
			"as-prefs", "clear-path", "default-local-pref",
			"local-pref", "local-pref4", "local-pref6",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"prefer-older-routes", "prepend-path", "prepends",
			"remove-private-asns", "transit-lock",
		}
		candidates = routeOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "filter" {
		filterOptions := []string{
			"as-set", "as-set-members", "dont-announce", "dont-receive",
			"filter-aspa", "filter-as-set", "filter-blocklist", "filter-bogon-asns",
			"filter-bogon-routes", "filter-irr", "filter-max-prefix",
			"filter-never-via-route-servers", "filter-prefix-length", "filter-rpki",
			"filter-transit-asns", "irr-accept-child-prefixes",
			"only-announce", "only-receive", "prefixes", "strict-rpki",
		}
		candidates = filterOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "community" {
		communityOptions := []string{
			"add-on-export", "add-on-import", "allow-blackhole-community", "announce",
			"blackhole-in", "blackhole-out", "community-prefs",
			"interpret-communities", "prefix-communities",
			"remove-all-communities", "remove-communities",
		}
		candidates = communityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "limit" {
		limitOptions := []string{
			"auto-as-set", "auto-as-set-members", "auto-import-limits",
			"export-limit4", "export-limit6", "export-limit-violation",
			"import-limit4", "import-limit6", "import-limit-violation",
			"receive-limit4", "receive-limit6", "receive-limit-violation",
		}
		candidates = limitOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "capability" {
		capabilityOptions := []string{
			"add-path-rx", "add-path-tx", "advertise-hostname",
			"disable-after-error", "honor-graceful-shutdown", "mp-unicast-46",
		}
		candidates = capabilityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "security" {
		securityOptions := []string{
			"enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security",
		}
		candidates = securityOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "role" {
		roleOptions := []string{
			"confederation-member", "require-roles", "role",
			"route-reflector", "route-server",
		}
		candidates = roleOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && words[2] == "policy" && words[4] == "hook" {
		hookOptions := []string{
			"post-import-filter", "pre-export", "pre-export-final",
			"pre-import-accept", "pre-import-filter", "session-global",
		}
		candidates = hookOptions
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}

	if len(words) >= 3 && words[0] == "set" && words[1] == "bgp" && isBGPGlobalFlag(words[2]) && len(words) <= 4 {
		candidates = []string{"disable"}
		prefix = words[len(words)-1]
		prefixWords = words[:len(words)-1]
	}
	if len(words) >= 4 && words[0] == "set" && words[1] == "bgp" && words[2] == "system" {
		if len(words) >= 5 && words[3] == "kernel" && isBGPKernelFlag(words[4]) && len(words) <= 6 {
			candidates = []string{"disable"}
			prefix = words[len(words)-1]
			prefixWords = words[:len(words)-1]
		}
		if len(words) >= 5 && words[3] == "optimizer" && isBGPOptimizerFlag(words[4]) && len(words) <= 6 {
			candidates = []string{"disable"}
			prefix = words[len(words)-1]
			prefixWords = words[:len(words)-1]
		}
	}
	if len(words) >= 6 && words[0] == "set" && words[1] == "bgp" && (words[2] == "peer" || words[2] == "policy") {
		lastOption := words[len(words)-2]
		secondLast := ""
		if len(words) >= 7 {
			secondLast = words[len(words)-3]
		}
		if isBGPPeerFlag(lastOption) {
			candidates = []string{"disable"}
			prefix = words[len(words)-1]
			prefixWords = words[:len(words)-1]
		} else if secondLast != "" && isBGPGroupedFlag(secondLast, lastOption) {
			candidates = []string{"disable"}
			prefix = words[len(words)-1]
			prefixWords = words[:len(words)-1]
		}
	}

	return prefixMatches(prefixWords, candidates, prefix)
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

func isBGPGlobalFlag(option string) bool {
	switch option {
	case "peeringdb-cache", "accept-default", "default-route", "merge-paths",
		"keep-filtered", "rpki-enable", "blackhole-bogon-asns", "no-announce",
		"no-accept", "stun":
		return true
	}
	return false
}

func isBGPKernelFlag(option string) bool {
	switch option {
	case "learn", "export", "reject-connected":
		return true
	}
	return false
}

func isBGPOptimizerFlag(option string) bool {
	switch option {
	case "probe-udp", "exit-on-cache-full":
		return true
	}
	return false
}

func isBGPPeerFlag(option string) bool {
	switch option {
	case "shutdown":
		return true
	}
	return false
}

func isBGPGroupedFlag(group, option string) bool {
	switch group {
	case "session":
		switch option {
		case "multihop", "passive", "direct", "bfd":
			return true
		}
	case "route":
		switch option {
		case "allow-local-as", "remove-private-asns", "prefer-older-routes",
			"announce-default", "announce-originated", "announce-all",
			"next-hop-self", "next-hop-self-ebgp", "next-hop-self-ibgp",
			"clear-path", "set-local-pref":
			return true
		}
	case "community":
		switch option {
		case "interpret-communities", "allow-blackhole-community",
			"blackhole-in", "blackhole-out":
			return true
		}
	case "filter":
		switch option {
		case "filter-rpki", "filter-irr", "filter-bogon-routes", "filter-bogon-asns",
			"filter-transit-asns", "filter-as-set", "filter-blocklist",
			"filter-prefix-length", "filter-max-prefix", "filter-never-via-route-servers",
			"filter-aspa", "strict-rpki", "irr-accept-child-prefixes":
			return true
		}
	case "limit":
		switch option {
		case "auto-import-limits", "auto-as-set", "auto-as-set-members":
			return true
		}
	case "security":
		switch option {
		case "enforce-first-as", "enforce-peer-nexthop", "force-peer-nexthop", "ttl-security":
			return true
		}
	case "role":
		switch option {
		case "route-reflector", "route-server", "confederation-member", "require-roles":
			return true
		}
	case "capability":
		switch option {
		case "add-path-tx", "add-path-rx", "honor-graceful-shutdown",
			"mp-unicast-46", "advertise-hostname", "disable-after-error":
			return true
		}
	}
	return false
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

func promptUsername() string {
	if loginUsername != "" {
		return loginUsername
	}

	for _, key := range []string{"FLOOFCTL_REAL_USER", "SUDO_USER", "USER", "LOGNAME"} {
		if value := os.Getenv(key); value != "" {
			return value
		}
	}

	return "floof"
}

func showCompare() {
	if !configSession.Open() {
		return
	}

	compare := configSession.Compare()
	if compare == "" {
		return
	}

	printWithPager(compare)
}

func configMarker() string {
	if !configSession.Open() {
		return "[.]"
	}

	count := configSession.Count()
	if count == 0 {
		return "[.]"
	}

	return fmt.Sprintf("[%d]", count)
}

func enterConfigurationMode() {
	currentMode = ConfigurationMode
	resetHelpCache()
	configSession.Begin(renderRunningConfig())
	hasUnsavedChanges = configSession.Count() > 0
	warnInheritedCandidate()
	warnPathvectorDrift()
	warnPendingCommitConfirm()
}

func pathvectorDigestFile() string {
	return filepath.Join(filepath.Dir(config.CandidateFile), "pathvector.sha256")
}

func pathvectorDigest() string {
	data, err := os.ReadFile(pathvectorFile)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func recordPathvectorDigest() {
	digest := pathvectorDigest()
	if digest == "" {
		return
	}

	if err := os.MkdirAll(filepath.Dir(pathvectorDigestFile()), 0755); err != nil {
		return
	}

	os.WriteFile(pathvectorDigestFile(), []byte(digest), 0600)
}

func warnInheritedCandidate() {
	if !configSession.Inherited() || configSession.Count() == 0 {
		return
	}

	fmt.Printf("warning: %d uncommitted changes carried over from a previous session\n", configSession.Count())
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

func warnPathvectorDrift() {
	recorded, err := os.ReadFile(pathvectorDigestFile())
	if err != nil {
		return
	}

	current := pathvectorDigest()
	if current == "" || current == strings.TrimSpace(string(recorded)) {
		return
	}

	fmt.Printf("warning: %s was modified outside floofctl\n", pathvectorFile)
	fmt.Println("use 'edit bgp raw' to review it and fold it into the candidate configuration")
}

func stageConfigStatement(line string) bool {
	if applyingCommit || currentMode != ConfigurationMode {
		return false
	}

	if !config.IsConfigStatement(line) && !stagesAsStaticRoute(line) {
		return false
	}

	if !configSession.Open() {
		configSession.Begin(renderRunningConfig())
	}

	if message, ok := validateStatement(line); !ok {
		fmt.Println(message)
		return true
	}

	configSession.Stage(line)
	hasUnsavedChanges = configSession.Count() > 0
	return true
}

func statementRank(statement string) int {
	ranks := []struct {
		prefix string
		rank   int
	}{
		{"set bgp policy", 15},
		{"set bgp peer", 20},
		{"set bgp system", 25},
		{"set bgp", 10},
		{"set hostname", 30},
		{"set system", 32},
		{"create user", 40},
		{"set service ssh key", 45},
		{"set service", 50},
		{"set security", 60},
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
	if len(tokens) < 2 || !isFloofOSHelpTopic(tokens) {
		return "", true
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

func validateCandidate(statements []string) bool {
	failed := 0

	for _, statement := range statements {
		if message, ok := validateStatement(statement); !ok {
			fmt.Printf("error: %s\n", statement)
			fmt.Printf("  %s\n", message)
			failed++
		}
	}

	if pendingStaticRouteChange(statements) {
		if message, ok := validateStaticRoutes(configSession.Candidate()); !ok {
			fmt.Println("error: static routes rejected by BIRD")
			fmt.Printf("  %s\n", message)
			failed++
		}
	}

	if failed > 0 {
		fmt.Println("error: configuration check-out failed")
		return false
	}

	return true
}

func statementIsInteractive(statement string) bool {
	tokens := strings.Fields(statement)
	return len(tokens) >= 4 &&
		tokens[0] == "set" && tokens[1] == "security" &&
		tokens[2] == "firewall" && tokens[3] == "rule"
}

func applyStatement(statement string) (string, bool) {
	lastCommandFailed = false

	if statementIsInteractive(statement) {
		processCommandInstantHelp(statement)
		return "", !lastCommandFailed
	}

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

	if matchesStatementPattern(tokens, "ip route add") && len(tokens) >= 6 {
		return "ip route del " + strings.Join(tokens[3:], " "), true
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

	switch {
	case len(tokens) >= 4 && tokens[0] == "set" && tokens[1] == "bgp" &&
		(tokens[2] == "peer" || tokens[2] == "policy"):
		return strings.Join(tokens[:4], " ")
	case len(tokens) >= 3 && tokens[0] == "create" && tokens[1] == "user":
		return strings.Join(tokens[:3], " ")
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

	sort.SliceStable(updates, func(i, j int) bool {
		return statementRank(updates[i]) < statementRank(updates[j])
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

	fmt.Printf("Warning: this commit drops %d saved lines for interfaces that are not present:\n", len(dropped))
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

	changes := config.Diff(renderRunningConfig(), state.Statements)
	pending, unsupported := orderedStatements(changes, state.Statements)

	for _, statement := range unsupported {
		fmt.Printf("warning: cannot restore the removal of '%s' automatically\n", statement)
	}

	applyingCommit = true
	for _, statement := range pending {
		applyStatement(statement)
	}
	applyingCommit = false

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

	if validateCandidate(pending) {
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

	if len(pending) == 0 {
		return true
	}

	if !validateCandidate(pending) {
		return false
	}

	applyingCommit = true
	defer func() { applyingCommit = false }()

	failed := 0
	for _, statement := range pending {
		output, ok := applyStatement(statement)
		if ok {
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
			fmt.Println("Error: 'system install' requires configuration mode")
			fmt.Println("Use 'configure' to enter configuration mode first")
			return false
		}
		if currentUser.Privilege < PrivilegeAdmin {
			fmt.Println("Error: Admin privilege required for system installation")
			return false
		}
		liner.Close()
		err := system.RunInstall()
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		}
		return true
	}

	if currentMode == OperationalMode && cmd != "show" && cmd != "configure" && cmd != "help" && cmd != "ping" && cmd != "traceroute" && cmd != "system" && cmd != "start" && cmd != "clear" {
		fmt.Println("Error: Only 'show' commands allowed in operational mode")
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

	if args[0] == "system" || (len(args) >= 3 && args[0] == "set" && args[1] == "system") || (len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "time") {
		handleSystemCommands(line, liner)
		return false
	}

	if args[0] == "dns" && len(args) >= 2 && args[1] == "name-server" {
		handleDNSCommand(args)
		return false
	}

	if isIpRouteCommand(args) {
		handleIpRouteCommand(args)
		return false
	}

	if isMplsCommand(args) {
		handleMplsCommand(args)
		return false
	}

	if isSrv6Command(args) {
		handleSrv6Command(args)
		return false
	}

	if isWireguardCommand(args) {
		handleWireguardCommand(args)
		return false
	}

	if isGreCommand(args) {
		handleGreCommand(args)
		return false
	}

	if isIpsecCommand(args) {
		handleIpsecCommand(args)
		return false
	}

	if isIpipCommand(args) {
		handleIpipCommand(args)
		return false
	}

	if isIkev2Command(args) {
		handleIkev2Command(args)
		return false
	}

	if isL3xcCommand(args) {
		handleL3xcCommand(args)
		return false
	}

	if isL2Command(args) {
		handleL2Command(args)
		return false
	}

	if isQosCommand(args) {
		handleQosCommand(args)
		return false
	}

	if isPolicerCommand(args) {
		handlePolicerCommand(args)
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

func showHelp(line string) {
	ensureBGPConfigLoaded()

	baseCmd := strings.TrimSpace(strings.TrimSuffix(line, "?"))
	baseCmd = strings.TrimSpace(baseCmd)

	if baseCmd != "" {
		args := strings.Fields(baseCmd)

		if !commandAllowedInCurrentMode(args[0]) {
			if isConfigurationVerb(args[0]) {
				fmt.Printf("Error: '%s' is available in configuration mode only\n", args[0])
			} else {
				fmt.Printf("unknown input `%s?'\n", args[0])
			}
			return
		}

		if len(args) == 1 && args[0] == "set" {
			var output strings.Builder
			output.WriteString("  all                                     Global configuration\n")
			output.WriteString("  bgp                                     BGP routing protocol configuration\n")
			output.WriteString("  hostname                                System hostname\n")
			output.WriteString("  protocol                                Routing protocol configuration\n")
			output.WriteString("  security [ firewall | fail2ban ]\n")
			output.WriteString("                                          Security and access control\n")
			output.WriteString("  service [ ssh | snmp ]\n")
			output.WriteString("                                          Service configuration\n")
			output.WriteString("  system                                  System configuration\n")
			vppCmd := exec.Command("vppctl", "set", "?")
			if vppOutput, err := vppCmd.CombinedOutput(); err == nil && len(vppOutput) > 0 {
				vppStr := strings.TrimSpace(string(vppOutput))
				if vppStr != "" {
					output.WriteString(vppStr)
					output.WriteString("\n")
				}
			}
			printWithPager(output.String())
			return
		}

		if len(args) >= 2 && args[0] == "set" && args[1] == "bgp" {
			captureAndPage(func() { showBGPHelp(args[2:]) })
			return
		}

		if len(args) >= 2 && args[0] == "delete" && args[1] == "bgp" {
			captureAndPage(func() { showDeleteBGPHelp(args[2:]) })
			return
		}

		if len(args) >= 1 && args[0] == "edit" {
			if len(args) == 1 {
				fmt.Println("  bgp                                     Edit BGP configuration")
				return
			}
			if len(args) >= 2 && args[1] == "bgp" {
				fmt.Println("  raw                                     Edit /etc/pathvector.yml directly")
				return
			}
		}

		if len(args) == 2 && args[0] == "set" && args[1] == "service" {
			fmt.Println("  ssh                                     SSH server configuration")
			fmt.Println("  snmp                                    SNMP agent configuration")
			return
		}

		if len(args) == 3 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" {
			fmt.Println("  port <1-65535>")
			fmt.Println("                                          SSH port (default: 22)")
			fmt.Println("  root-login [ enable | disable ]")
			fmt.Println("                                          Root login permission (default: disable)")
			fmt.Println("  password-auth [ enable | disable ]")
			fmt.Println("                                          Password authentication (default: enable)")
			fmt.Println("  listen-address <ip>")
			fmt.Println("                                          Listen address (default: 0.0.0.0, ::)")
			fmt.Println("  key <username> <public-key>")
			fmt.Println("                                          Add SSH public key for user")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "port" {
			fmt.Println("  <1-65535>                               SSH port number")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "root-login" {
			fmt.Println("  enable                                  Allow root login")
			fmt.Println("  disable                                 Deny root login")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "password-auth" {
			fmt.Println("  enable                                  Enable password authentication")
			fmt.Println("  disable                                 Disable password authentication (key-only)")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "listen-address" {
			fmt.Println("  <ip-address>                            IP address to listen on")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "key" {
			fmt.Println("  <username>                              Username to add SSH key for")
			return
		}

		if len(args) == 5 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "key" {
			fmt.Println("  <public-key>                            SSH public key (ssh-rsa/ssh-ed25519 ...)")
			return
		}

		if len(args) == 5 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" {
			fmt.Println("  <cr>                                    Apply configuration")
			return
		}

		if len(args) == 3 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" {
			fmt.Println("  enable                                  Enable SNMP agent")
			fmt.Println("  disable                                 Disable SNMP agent")
			fmt.Println("  community <string>")
			fmt.Println("                                          SNMP community string (default: public)")
			fmt.Println("  location <string>")
			fmt.Println("                                          System location")
			fmt.Println("  contact <string>")
			fmt.Println("                                          System contact")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" && args[3] == "enable" {
			fmt.Println("  <cr>                                    Enable SNMP agent")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" && args[3] == "disable" {
			fmt.Println("  <cr>                                    Disable SNMP agent")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" && args[3] == "community" {
			fmt.Println("  <string>                                SNMP community string")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" && args[3] == "location" {
			fmt.Println("  <string>                                System location description")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" && args[3] == "contact" {
			fmt.Println("  <string>                                System contact email/name")
			return
		}

		if len(args) == 5 && args[0] == "set" && args[1] == "service" && args[2] == "snmp" {
			fmt.Println("  <cr>                                    Apply configuration")
			return
		}

		if len(args) == 1 && args[0] == "start" {
			fmt.Println("  shell                                   Start a Linux shell session")
			return
		}

		if len(args) == 2 && args[0] == "start" && args[1] == "shell" {
			fmt.Println("  <cr>                                    Start Linux shell")
			return
		}

		if len(args) == 2 && args[0] == "set" && args[1] == "all" {
			fmt.Println("  logging                                 Logging control")
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "all" && args[2] == "logging" {
			if len(args) == 3 {
				fmt.Println("  disable                                 Disable all logging systems")
				fmt.Println("  enable                                  Enable all logging systems")
				return
			}
			if len(args) == 4 && args[3] == "enable" {
				fmt.Println("  <cr>                                    Apply configuration")
				return
			}
			if args[3] == "disable" {
				switch len(args) {
				case 4:
					fmt.Println("  confirm                                 Confirm disabling every logging system")
					return
				case 5:
					if args[4] == "confirm" {
						fmt.Println("  <cr>                                    Apply configuration")
						return
					}
				}
			}
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			return
		}

		if len(args) == 2 && args[0] == "set" && args[1] == "security" {
			fmt.Println("  firewall [ enable | disable | rule ]")
			fmt.Println("                                          Firewall configuration (nftables)")
			fmt.Println("  fail2ban [ enable | disable | maxretry ]")
			fmt.Println("                                          Intrusion prevention system")
			fmt.Println("  rate-limit ssh <connections-per-minute>")
			fmt.Println("                                          SSH connection rate limiting")
			return
		}

		if len(args) == 3 && args[0] == "set" && args[1] == "security" && args[2] == "firewall" {
			fmt.Println("  enable                                  Enable firewall")
			fmt.Println("  disable                                 Disable firewall")
			fmt.Println("  rule <name> protocol <tcp|udp> port <port> [src-address <ip/cidr>] action <accept|drop>")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "firewall" && args[3] == "enable" {
			fmt.Println("  <cr>                                    Enable firewall")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "firewall" && args[3] == "disable" {
			fmt.Println("  <cr>                                    Disable firewall")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "firewall" && args[3] == "rule" {
			fmt.Println("  <name>                                  Unique rule name")
			return
		}

		if len(args) >= 5 && args[0] == "set" && args[1] == "security" && args[2] == "firewall" && args[3] == "rule" {
			fmt.Println("Usage: set security firewall rule <name> protocol <tcp|udp> port <port> [src-address <ip/cidr>] action <accept|drop>")
			fmt.Println()
			fmt.Println("Parameters:")
			fmt.Println("  protocol                                tcp or udp")
			fmt.Println("  port                                    Port number (1-65535)")
			fmt.Println("  src-address                             Source IP/CIDR (optional)")
			fmt.Println("  action                                  accept or drop")
			fmt.Println()
			fmt.Println("Examples:")
			fmt.Println("  set security firewall rule web protocol tcp port 80 action accept")
			fmt.Println("  set security firewall rule ssh-lan protocol tcp port 22 src-address 192.168.1.0/24 action accept")
			return
		}

		if len(args) == 3 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" {
			fmt.Println("  enable                                  Enable fail2ban")
			fmt.Println("  disable                                 Disable fail2ban")
			fmt.Println("  maxretry <number>                       Maximum retry attempts (default: 3)")
			fmt.Println("  bantime <seconds>                       Ban duration in seconds (default: 600)")
			fmt.Println("  jail <name> [enable|disable]")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "enable" {
			fmt.Println("  <cr>                                    Enable fail2ban")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "disable" {
			fmt.Println("  <cr>                                    Disable fail2ban")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "maxretry" {
			fmt.Println("  <number>                                Maximum login attempts before ban")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "bantime" {
			fmt.Println("  <seconds>                               Ban duration in seconds")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "firewall" && args[3] == "rule" {
			fmt.Println("  <name>                                  Unique rule name")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "maxretry" {
			fmt.Println("  <number>                                Maximum login attempts before ban (default: 3)")
			return
		}

		if len(args) == 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "bantime" {
			fmt.Println("  <seconds>                               Ban duration in seconds (default: 600)")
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
			fmt.Println("  clock                                   Manual time configuration")
			fmt.Println("  logging                                 Audit log control")
			fmt.Println("  ntp                                     NTP server configuration")
			fmt.Println("  time-zone                               Timezone configuration")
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
			if len(args) == 3 {
				fmt.Println("  disable                                 Disable audit logging")
				fmt.Println("  enable                                  Enable audit logging")
				return
			}
			if len(args) == 4 && (args[3] == "enable" || args[3] == "disable") {
				fmt.Println("  <cr>                                    Apply configuration")
				return
			}
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "system" && args[2] == "ntp" {
			if len(args) == 3 {
				fmt.Println("  server                                  Add NTP server")
				return
			}
			if args[3] == "server" {
				switch len(args) {
				case 4:
					fmt.Println("  <hostname>                              NTP server address")
					return
				case 5:
					fmt.Println("  <cr>                                    Add this NTP server")
					return
				}
			}
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			return
		}

		if len(args) == 1 && args[0] == "show" {
			var output strings.Builder
			output.WriteString("  <cr>                                    Display current configuration\n")
			output.WriteString("  backups                                 Show all backups\n")
			output.WriteString("  bgp                                     BGP sessions, peers and logs\n")
			output.WriteString("  clock                                   Current system time\n")
			output.WriteString("  compare                                 Difference between candidate and running configuration\n")
			output.WriteString("  protocol                                Routing protocol information\n")
			output.WriteString("  resource                                System resources\n")
			output.WriteString("  running-config                          Current configuration\n")
			output.WriteString("  security                                Security and access control\n")
			output.WriteString("  service                                 Service status and configuration\n")
			output.WriteString("  snmp                                    SNMP agent status\n")
			output.WriteString("  system                                  System information\n")
			output.WriteString("  traffic                                 Interface traffic\n")
			output.WriteString("  users                                   CLI users\n")
			output.WriteString("  wireguard keypair [<name>] | keypairs\n")
			output.WriteString("                                          WireGuard keypairs\n")
			vppCmd := exec.Command("vppctl", "show", "?")
			if vppOutput, err := vppCmd.CombinedOutput(); err == nil && len(vppOutput) > 0 {
				vppStr := strings.TrimSpace(string(vppOutput))
				if vppStr != "" {
					output.WriteString(vppStr)
					output.WriteString("\n")
				}
			}

			printWithPager(output.String())
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "wireguard" {
			fmt.Println("  keypair <name>")
			fmt.Println("                                          Show specific WireGuard keypair")
			fmt.Println("  keypairs                                Show all WireGuard keypairs")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("  <name>                                  Name of keypair to show")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("  <cr>                                    Show the specified keypair")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "wireguard" && args[2] == "keypairs" {
			fmt.Println("  <cr>                                    Show all WireGuard keypairs")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "bgp" {
			fmt.Println("  <cr>                                    BGP session summary")
			fmt.Println("  logging                                 BGP routing logs")
			fmt.Println("  neighbor                                Show BGP neighbor by IP")
			fmt.Println("  peer                                    Show specific BGP peer")
			fmt.Println("  summary                                 BGP session summary")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "peer" {
			peerNames := getBGPPeerNames()
			if len(peerNames) > 0 {
				for _, name := range peerNames {
					fmt.Printf("  %s\n", name)
				}
			} else {
				fmt.Println("  <peer-name>                             Name of BGP peer")
			}
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "bgp" && args[2] == "peer" {
			fmt.Println("  <cr>                                    Show peer status")
			fmt.Println("  summary                                 Show detailed peer info from BIRD")
			fmt.Println("  advertised-routes					   Show routes advertised to this peer")
			fmt.Println("  received-routes                         Show routes received from this peer")
			fmt.Println("  rejected-routes                         Show routes rejected from this peer")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "neighbor" {
			fmt.Println("  <ip-address>                            IP address of BGP neighbor")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "bgp" && args[2] == "neighbor" {
			fmt.Println("  <cr>                                    Show neighbor status")
			fmt.Println("  summary                                 Show detailed neighbor info from BIRD")
			return
		}

		if len(args) >= 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "logging" {
			switch {
			case len(args) == 3:
				fmt.Println("  <cr>                                    Show the last 100 lines")
				fmt.Println("  last                                    Show the last N lines")
			case args[3] != "last":
				fmt.Printf("unknown input `%s?'\n", args[3])
			case len(args) == 4:
				fmt.Println("  <1-1000000>                             Number of lines to show")
			case len(args) == 5:
				fmt.Println("  <cr>                                    Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[5])
			}
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "bgp" && args[2] == "summary" {
			fmt.Println("  <cr>                                    Show BGP peer summary")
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
			fmt.Println("  peer                                    Clear BGP peer session")
			return
		}

		if len(args) == 3 && args[0] == "clear" && args[1] == "bgp" && args[2] == "peer" {
			peerNames := getBGPPeerNames()
			if len(peerNames) > 0 {
				for _, name := range peerNames {
					fmt.Printf("  %s\n", name)
				}
			} else {
				fmt.Println("  <peer-name>                             Name of BGP peer")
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
			fmt.Println("  <cr>                                    System information")
			fmt.Println("  commit                                  Commit history")
			fmt.Println("  logging                                 Audit logs")
			fmt.Println("  time                                    Date, time, timezone, NTP")
			return
		}

		if len(args) >= 3 && args[0] == "show" && args[1] == "system" && args[2] == "logging" {
			if len(args) == 3 {
				fmt.Println("  <cr>                                    Show the last 50 entries")
				fmt.Println("  commit                                  Commit entries only")
				fmt.Println("  config                                  Configuration entries only")
				fmt.Println("  last                                    Show the last N entries")
				fmt.Println("  today                                   Entries recorded today")
				fmt.Println("  user                                    Filter by user")
				return
			}

			switch args[3] {
			case "commit", "config", "today":
				if len(args) == 4 {
					fmt.Println("  <cr>                                    Execute command")
					return
				}
			case "last":
				if len(args) == 4 {
					fmt.Println("  <1-1000000>                             Number of entries to show")
					return
				}
				if len(args) == 5 {
					fmt.Println("  <cr>                                    Execute command")
					return
				}
			case "user":
				if len(args) == 4 {
					names := listAuditLogUsernames()
					if len(names) == 0 {
						fmt.Println("  <username>                              User to filter on")
						return
					}
					for _, name := range names {
						fmt.Printf("  %-38s  Entries recorded for this user\n", name)
					}
					return
				}
				if len(args) == 5 {
					fmt.Println("  <cr>                                    Execute command")
					return
				}
			}

			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "system" && args[2] == "commit" {
			fmt.Println("  <cr>                                    Show commit history")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "system" && args[2] == "time" {
			fmt.Println("  <cr>                                    Show current time and timezone")
			return
		}

		if len(args) >= 3 && args[0] == "show" && args[1] == "traffic" && args[2] == "interface" {
			switch len(args) {
			case 3:
				fmt.Println("  <interface>                             Interface name for traffic monitoring")
			case 4:
				fmt.Println("  <cr>                                    Start the traffic monitor")
			default:
				fmt.Printf("unknown input `%s?'\n", args[4])
			}
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "compare" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "clock" {
			fmt.Println("  <cr>                                    Current system time")
			return
		}

		if len(args) == 1 && args[0] == "clear" {
			fmt.Println("  <cr>                                    Clear the screen")
		}

		if len(args) >= 2 && args[0] == "show" && args[1] == "running-config" {
			switch len(args) {
			case 2:
				fmt.Println("  <cr>                                    Configured settings")
				fmt.Println("  all                                     Include settings left at their default")
			case 3:
				if args[2] != "all" {
					fmt.Printf("unknown input `%s?'\n", args[2])
					return
				}
				fmt.Println("  <cr>                                    Execute command")
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "security" {
			fmt.Println("  <cr>                                    All security settings")
			fmt.Println("  firewall [ status | rules | counters ]")
			fmt.Println("                                          Firewall configuration and status")
			fmt.Println("  fail2ban [ status | banned ]")
			fmt.Println("                                          Intrusion prevention status")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "security" && args[2] == "firewall" {
			fmt.Println("  <cr>                                    Firewall status")
			fmt.Println("  status                                  Service status and statistics")
			fmt.Println("  rules                                   Active firewall rules")
			fmt.Println("  counters                                Per-rule packet and byte counters")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "security" && args[2] == "fail2ban" {
			fmt.Println("  <cr>                                    Fail2ban status")
			fmt.Println("  status                                  Service status and jails")
			fmt.Println("  banned                                  Currently banned IP addresses")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "traffic" {
			fmt.Println("  interface                               Real-time interface traffic monitoring")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "service" {
			fmt.Println("  <cr>                                    Show all services status")
			fmt.Println("  ssh                                     SSH service configuration")
			fmt.Println("  snmp                                    SNMP service status")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "service" && args[2] == "ssh" {
			fmt.Println("  <cr>                                    Show SSH configuration")
			return
		}

		if len(args) == 3 && args[0] == "show" && args[1] == "service" && args[2] == "snmp" {
			fmt.Println("  <cr>                                    SNMP status")
			fmt.Println("  status                                  Agent status and uptime")
			fmt.Println("  config                                  Current configuration")
			fmt.Println("  statistics                              Query statistics")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "users" {
			fmt.Println("  <cr>                                    List all CLI users")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "backups" {
			fmt.Println("  <cr>                                    List all configuration backups")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "resource" {
			fmt.Println("  <cr>                                    System resource utilization")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "running-config" {
			fmt.Println("  <cr>                                    Display current configuration")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "logging" {
			fmt.Println("  <cr>                                    VPP logging configuration")
			fmt.Println("                                          (for the FloofOS audit log use 'show system logging')")
			return
		}

		if len(args) == 2 && args[0] == "show" && args[1] == "version" {
			fmt.Println("  <cr>                                    Show FloofOS and VPP version")
			return
		}

		if len(args) == 1 && args[0] == "commit" {
			fmt.Println("  <cr>                                    Commit configuration")
			fmt.Println("  check                                   Validate the candidate without committing")
			fmt.Println("  comment                                 Add commit comment")
			fmt.Println("  confirmed <minutes>                     Roll back unless confirmed by another commit")
			return
		}

		if len(args) >= 2 && args[0] == "commit" && args[1] == "confirmed" {
			switch len(args) {
			case 2:
				fmt.Println("  <1-60>                                  Minutes to wait for confirmation")
			case 3:
				fmt.Println("  <cr>                                    Commit with automatic rollback")
			default:
				fmt.Printf("unknown input `%s?'\n", args[3])
			}
			return
		}

		if len(args) == 2 && args[0] == "commit" && args[1] == "check" {
			fmt.Println("  <cr>                                    Validate the candidate configuration")
			return
		}

		if len(args) == 2 && args[0] == "commit" && args[1] == "comment" {
			fmt.Println("  <comment>                               Commit description")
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
			switch len(args) {
			case 2:
				fmt.Println("  time-zone                               Reset time-zone to default")
				fmt.Println("  logging                                 Reset audit logging to default")
			case 3:
				switch args[2] {
				case "time-zone":
					fmt.Printf("  <cr>                                    Reset time-zone to default (%s)\n", defaultTimezone)
				case "logging":
					fmt.Println("  <cr>                                    Reset audit logging to default (enabled)")
				default:
					fmt.Printf("unknown input `%s?'\n", args[2])
				}
			default:
				fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			}
			return
		}

		if len(args) == 1 && args[0] == "delete" {
			var output strings.Builder
			output.WriteString("  bgp [ peer | policy | system ]\n")
			output.WriteString("                                          BGP routing protocol configuration\n")
			output.WriteString("  hostname                                Reset hostname to default\n")
			output.WriteString("  system [ time-zone | logging ]\n")
			output.WriteString("                                          Reset system settings to default\n")
			output.WriteString("  user <username>\n")
			output.WriteString("                                          Delete CLI user\n")
			output.WriteString("  wireguard keypair <name>\n")
			output.WriteString("                                          Delete WireGuard keypair\n")
			output.WriteString("  security firewall rule <name>\n")
			output.WriteString("                                          Delete firewall rule\n")
			output.WriteString("  service [ ssh | snmp ]\n")
			output.WriteString("                                          Reset service configurations to default\n")
			vppCmd := exec.Command("vppctl", "delete", "?")
			if vppOutput, err := vppCmd.CombinedOutput(); err == nil && len(vppOutput) > 0 {
				vppStr := strings.TrimSpace(string(vppOutput))
				if vppStr != "" {
					output.WriteString(vppStr)
					output.WriteString("\n")
				}
			}
			printWithPager(output.String())
			return
		}

		if len(args) >= 2 && args[0] == "delete" && args[1] == "user" {
			switch len(args) {
			case 2:
				names := listCLIUsernames()
				if len(names) == 0 {
					fmt.Println("  <username>                              Username to delete")
					return
				}
				for _, name := range names {
					fmt.Printf("  %-38s  Delete this user\n", name)
				}
				fmt.Println("  <username>                              Username to delete")
			case 3:
				fmt.Println("  <cr>                                    Delete the specified user")
			default:
				fmt.Printf("unknown input `%s?'\n", args[3])
			}
			return
		}

		if len(args) == 2 && args[0] == "delete" && args[1] == "wireguard" {
			fmt.Println("  keypair                                 Delete WireGuard keypair")
			return
		}

		if len(args) == 3 && args[0] == "delete" && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("  <name>                                  Name of keypair to delete")
			return
		}

		if len(args) == 4 && args[0] == "delete" && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("  <cr>                                    Delete the specified keypair")
			return
		}

		if len(args) == 2 && args[0] == "delete" && args[1] == "service" {
			fmt.Println("  ssh                                     Reset SSH configuration")
			fmt.Println("  snmp                                    Reset SNMP configuration")
			return
		}

		if len(args) == 3 && args[0] == "delete" && args[1] == "service" && args[2] == "ssh" {
			fmt.Println("  port                                    Reset SSH port to default (22)")
			fmt.Println("  root-login                              Reset root-login to default (disable)")
			fmt.Println("  password-auth Reset password-auth to default (enable)")
			fmt.Println("  listen-address")
			fmt.Println("                                          Reset listen-address to default (0.0.0.0, ::)")
			fmt.Println("  key <username>")
			fmt.Println("                                          Delete SSH keys for user")
			return
		}

		if len(args) == 4 && args[0] == "delete" && args[1] == "service" && args[2] == "ssh" && args[3] == "key" {
			fmt.Println("  <username>                              Username to delete SSH keys for")
			return
		}

		if len(args) == 4 && args[0] == "delete" && args[1] == "service" && args[2] == "ssh" {
			fmt.Println("  <cr>                                    Reset to default")
			return
		}

		if len(args) == 5 && args[0] == "delete" && args[1] == "service" && args[2] == "ssh" && args[3] == "key" {
			fmt.Println("  <cr>                                    Delete SSH keys for user")
			return
		}

		if len(args) == 3 && args[0] == "delete" && args[1] == "service" && args[2] == "snmp" {
			fmt.Println("  <cr>                                    Disable SNMP service")
			fmt.Println("  community                               Reset community to default (public)")
			fmt.Println("  location                                Remove location setting")
			fmt.Println("  contact                                 Remove contact setting")
			return
		}

		if len(args) == 4 && args[0] == "delete" && args[1] == "service" && args[2] == "snmp" {
			fmt.Println("  <cr>                                    Reset to default")
			return
		}

		if len(args) == 2 && args[0] == "delete" && args[1] == "security" {
			fmt.Println("  firewall rule <name>")
			fmt.Println("                                          Delete firewall rule")
			return
		}

		if len(args) == 3 && args[0] == "delete" && args[1] == "security" && args[2] == "firewall" {
			fmt.Println("  rule <name>                             Delete firewall rule by name")
			return
		}

		if len(args) == 1 && args[0] == "backup" {
			fmt.Println("  export <name> [path <path>]")
			fmt.Println("                                          Export backup as .tar.gz")
			fmt.Println("  import <name> [path <path>]")
			fmt.Println("                                          Import backup from .tar.gz")
			return
		}

		if len(args) == 2 && args[0] == "backup" && args[1] == "export" {
			fmt.Println("  <name>                                  Backup name")
			fmt.Println("  path                                    Custom export path")
			return
		}

		if len(args) == 2 && args[0] == "backup" && args[1] == "import" {
			fmt.Println("  <name>                                  Backup name to import")
			fmt.Println("  path                                    Custom import path")
			return
		}

		if len(args) == 1 && args[0] == "rollback" {
			fmt.Println("  <cr>                                    Rollback to previous commit")
			fmt.Println("  <0-49>                                  Rollback to specific commit number")
			return
		}

		if len(args) == 1 && args[0] == "system" {
			fmt.Println("  reboot                                  Reboot the system")
			fmt.Println("  install                                 Install FloofOS to permanent storage")
			return
		}

		if len(args) == 2 && args[0] == "system" && args[1] == "reboot" {
			fmt.Println("  <cr>                                    Reboot the system")
			return
		}

		if len(args) == 1 && args[0] == "create" {
			var output strings.Builder
			output.WriteString("  user <username> password <password> [ssh-key <key>]\n")
			output.WriteString("                                          Create new CLI user with optional SSH key\n")
			output.WriteString("  wireguard keypair [name <name>]\n")
			output.WriteString("                                          Generate WireGuard keypair for VPN tunnels\n")
			vppCmd := exec.Command("vppctl", "create", "?")
			if vppOutput, err := vppCmd.CombinedOutput(); err == nil && len(vppOutput) > 0 {
				vppStr := strings.TrimSpace(string(vppOutput))
				if vppStr != "" {
					output.WriteString(vppStr)
					output.WriteString("\n")
				}
			}
			printWithPager(output.String())
			return
		}

		if len(args) == 2 && args[0] == "create" && args[1] == "wireguard" {
			fmt.Println("  keypair                                 Generate WireGuard keypair")
			return
		}

		if len(args) == 3 && args[0] == "create" && args[1] == "wireguard" && args[2] == "keypair" {
			fmt.Println("  <cr>                                    Generate keypair with auto-generated name")
			fmt.Println("  name                                    Specify keypair name")
			return
		}

		if len(args) == 4 && args[0] == "create" && args[1] == "wireguard" && args[2] == "keypair" && args[3] == "name" {
			fmt.Println("  <name>                                  Name for the WireGuard keypair")
			return
		}

		if len(args) == 5 && args[0] == "create" && args[1] == "wireguard" && args[2] == "keypair" && args[3] == "name" {
			fmt.Println("  <cr>                                    Generate keypair with specified name")
			return
		}

		if len(args) == 2 && args[0] == "create" && args[1] == "user" {
			fmt.Println("  <username>                              Username for new CLI user")
			return
		}

		if len(args) == 3 && args[0] == "create" && args[1] == "user" {
			fmt.Println("  password                                Set password for user")
			return
		}

		if len(args) == 4 && args[0] == "create" && args[1] == "user" && args[3] == "password" {
			fmt.Println("  <password>                              Password for new user")
			return
		}

		if len(args) >= 5 && args[0] == "create" && args[1] == "user" && args[3] == "password" {
			switch {
			case len(args) == 5:
				fmt.Println("  <cr>                                    Create user with password only")
				fmt.Println("  ssh-key                                 Add SSH public key")
			case args[5] != "ssh-key":
				fmt.Printf("unknown input `%s?'\n", args[5])
			case len(args) == 6:
				fmt.Println("  <public-key>                            SSH public key (ssh-ed25519 AAAA... user@host)")
			default:
				fmt.Println("  <cr>                                    Create user with password and SSH key")
			}
			return
		}

		if len(args) == 1 && args[0] == "traceroute" {
			showTracerouteHelp()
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

		if len(args) == 4 && args[0] == "show" && args[1] == "security" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 4 && args[0] == "show" && args[1] == "service" {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 5 && args[0] == "show" && args[1] == "bgp" && (args[2] == "peer" || args[2] == "neighbor") {
			fmt.Println("  <cr>                                    Execute command")
			return
		}

		if len(args) == 5 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" &&
			(args[3] == "maxretry" || args[3] == "bantime") {
			fmt.Println("  <cr>                                    Apply configuration")
			return
		}

		if len(args) >= 4 && args[0] == "set" && args[1] == "security" && args[2] == "fail2ban" && args[3] == "jail" {
			switch len(args) {
			case 4:
				fmt.Println("  <name>                                  Jail name (e.g. sshd)")
			case 5:
				fmt.Println("  enable                                  Enable this jail")
				fmt.Println("  disable                                 Disable this jail")
			case 6:
				fmt.Println("  <cr>                                    Apply configuration")
			default:
				fmt.Printf("unknown input `%s?'\n", args[6])
			}
			return
		}

		if len(args) >= 3 && args[0] == "set" && args[1] == "security" && args[2] == "rate-limit" {
			switch len(args) {
			case 3:
				fmt.Println("  ssh <connections-per-minute>")
				fmt.Println("                                          SSH connection rate limiting")
			case 4:
				fmt.Println("  <1-1000>                                Connections per minute")
			case 5:
				fmt.Println("  <cr>                                    Apply configuration")
			default:
				fmt.Printf("unknown input `%s?'\n", args[5])
			}
			return
		}

		if len(args) == 5 && args[0] == "delete" && args[1] == "security" && args[2] == "firewall" && args[3] == "rule" {
			fmt.Println("  <cr>                                    Delete the specified rule")
			return
		}

		if len(args) >= 6 && args[0] == "set" && args[1] == "service" && args[2] == "ssh" && args[3] == "key" {
			fmt.Println("  <cr>                                    Add the SSH public key")
			return
		}
	}

	if baseCmd == "" {
		var output strings.Builder
		if currentMode == OperationalMode {
			output.WriteString("  configure                               Enter configuration mode\n")
			output.WriteString("  help                                    Display this text\n")
			output.WriteString("  ping                                    Ping remote host\n")
			output.WriteString("  show                                    Show system information\n")
			output.WriteString("  start shell                             Start a Linux shell session\n")
			output.WriteString("  system                                  System operations\n")
			output.WriteString("  traceroute                              Trace route to destination\n")
		} else {
			output.WriteString("  backup                                  Backup and restore operations\n")
			output.WriteString("  commit                                  Commit configuration changes\n")
			output.WriteString("  create                                  Create system objects\n")
			output.WriteString("  delete                                  Delete system objects\n")
			output.WriteString("  exit                                    Exit configuration mode\n")
			output.WriteString("  ping                                    Ping remote host\n")
			output.WriteString("  rollback                                Rollback to previous configuration\n")
			output.WriteString("  set                                     Set configuration parameters\n")
			output.WriteString("  show                                    Show configuration and status\n")
			output.WriteString("  system                                  System operations\n")
			output.WriteString("  traceroute                              Trace route to destination\n")
			vppCmd := exec.Command("vppctl", "?")
			if vppOutput, err := vppCmd.CombinedOutput(); err == nil && len(vppOutput) > 0 {
				vppStr := strings.TrimSpace(string(vppOutput))
				if vppStr != "" {
					output.WriteString(vppStr)
					output.WriteString("\n")
				}
			}
		}
		printWithPager(output.String())
		return
	}

	args := strings.Fields(baseCmd)

	if len(args) > 0 && args[0] == "traceroute" {
		showTracerouteHelp()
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
	case "backup", "rollback", "commit", "edit":
		return true
	case "set", "show", "delete", "create", "clear":
		switch args[1] {
		case "all", "backups", "bgp", "hostname", "resource", "running-config",
			"security", "service", "system", "traffic", "user", "users", "wireguard":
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
		if currentMode == ConfigurationMode && hasUnsavedChanges {
			fmt.Println("Warning: You have unsaved configuration. Please 'commit' before reboot")
			fmt.Print("Reboot anyway? (Y/N): ")
		} else {
			fmt.Print("Reboot system now? (Y/N): ")
		}

		response, err := l.Prompt("")
		if err != nil {
			fmt.Println("\nReboot cancelled.")
			return
		}
		response = strings.TrimSpace(strings.ToUpper(response))
		if response != "Y" && response != "YES" {
			fmt.Println("Reboot cancelled.")
			return
		}

		fmt.Println("Rebooting system...")
		auditLogInfo("System reboot initiated")
		cmd := exec.Command("systemctl", "reboot")
		if err := cmd.Run(); err != nil {
			cmd = exec.Command("reboot")
			cmd.Run()
		}
		return
	}

	if !handleSystemConfigCommands(args) {
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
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

	if len(args) >= 4 && args[0] == "set" && args[1] == "system" && args[2] == "clock" {
		return setSystemClock(args[3:])
	}

	if len(args) >= 4 && args[0] == "set" && args[1] == "system" && args[2] == "logging" {
		if len(args) > 4 {
			return false
		}
		switch args[3] {
		case "enable":
			setLogSystemEnable()
		case "disable":
			setLogSystemDisable()
		default:
			return false
		}
		return true
	}

	return false
}

func setSystemTimezone(args []string) bool {
	if len(args) != 1 {
		return false
	}

	timezone := args[0]
	if !isValidTimezone(timezone) {
		fmt.Printf("Error: Unknown timezone '%s'\n", timezone)
		fmt.Println("Type 'set system time-zone ?' for the list of supported timezones")
		return true
	}

	if output, err := exec.Command("timedatectl", "set-timezone", timezone).CombinedOutput(); err != nil {
		os.Remove("/etc/localtime")
		if linkErr := exec.Command("ln", "-sf", "/usr/share/zoneinfo/"+timezone, "/etc/localtime").Run(); linkErr != nil {
			fmt.Printf("Error: Failed to set timezone: %v\n", linkErr)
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

func chronyConfigPath() string {
	for _, path := range []string{"/etc/chrony/chrony.conf", "/etc/chrony.conf"} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return "/etc/chrony/chrony.conf"
}

func setNTPServer(args []string) bool {
	if len(args) != 1 {
		return false
	}

	server := args[0]
	service := detectNTPService()
	if service == "" {
		fmt.Println("Error: No NTP daemon is installed on this system")
		fmt.Println("Install chrony to enable time synchronization")
		return true
	}
	if service == "systemd-timesyncd" {
		fmt.Println("Error: systemd-timesyncd does not support per-server configuration from the CLI")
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
		fmt.Printf("Error: Failed to write %s: %v\n", confPath, err)
		return true
	}

	exec.Command("timedatectl", "set-ntp", "true").Run()

	if output, err := exec.Command("systemctl", "restart", service).CombinedOutput(); err != nil {
		fmt.Printf("Error: Failed to restart %s\n", service)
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

func setSystemClock(args []string) bool {
	if len(args) != 2 {
		return false
	}

	datetime := strings.Join(args, " ")
	if _, err := time.Parse("2006-01-02 15:04:05", datetime); err != nil {
		fmt.Printf("Error: Invalid time '%s'\n", datetime)
		fmt.Println("Format: YYYY-MM-DD HH:MM:SS")
		return true
	}

	exec.Command("timedatectl", "set-ntp", "false").Run()

	output, err := exec.Command("timedatectl", "set-time", datetime).CombinedOutput()
	if err != nil {
		if dateErr := exec.Command("date", "-s", datetime).Run(); dateErr != nil {
			fmt.Printf("Error: Failed to set system clock: %v\n", err)
			if trimmed := strings.TrimSpace(string(output)); trimmed != "" {
				fmt.Println(trimmed)
			}
			return true
		}
	}

	fmt.Printf("System clock set to %s\n", datetime)
	fmt.Println("NTP synchronization disabled, use 'set system ntp server' to re-enable")
	hasUnsavedChanges = true
	auditLogConfig(fmt.Sprintf("Set system clock to %s", datetime))
	return true
}

func handleDNSCommand(args []string) {
	if len(args) < 3 {
		fmt.Println("Usage: dns name-server <ip-address> [del]")
		return
	}

	if args[1] != "name-server" {
		fmt.Println("Usage: dns name-server <ip-address> [del]")
		return
	}

	ipAddress := args[2]
	isDelete := false

	if len(args) >= 4 && args[3] == "del" {
		isDelete = true
	}

	if isDelete {
		fmt.Printf("Removing DNS nameserver %s...\n", ipAddress)

		vppCmd := exec.Command("vppctl", "dns", "name-server", ipAddress, "del")
		vppOutput, vppErr := vppCmd.CombinedOutput()
		if vppErr != nil {
			fmt.Printf("Error removing DNS from VPP: %v\n", vppErr)
			if len(vppOutput) > 0 {
				fmt.Print(string(vppOutput))
			}
		} else if len(vppOutput) > 0 {
			fmt.Print(string(vppOutput))
		}

		resolvConf := "/etc/resolv.conf"
		data, err := os.ReadFile(resolvConf)
		if err != nil {
			fmt.Printf("Warning: Could not read %s: %v\n", resolvConf, err)
			return
		}

		lines := strings.Split(string(data), "\n")
		var newLines []string
		targetLine := "nameserver " + ipAddress
		removed := false

		for _, line := range lines {
			if strings.TrimSpace(line) == targetLine {
				removed = true
				continue
			}
			newLines = append(newLines, line)
		}

		if removed {
			newContent := strings.Join(newLines, "\n")
			err = os.WriteFile(resolvConf, []byte(newContent), 0644)
			if err != nil {
				fmt.Printf("Warning: Could not update %s: %v\n", resolvConf, err)
			} else {
				auditLogConfig(fmt.Sprintf("Removed DNS nameserver %s", ipAddress))
			}
		} else {
			fmt.Printf("DNS nameserver %s not found in %s\n", ipAddress, resolvConf)
		}

	} else {
		fmt.Printf("Adding DNS nameserver %s...\n", ipAddress)

		vppCmd := exec.Command("vppctl", "dns", "name-server", ipAddress)
		vppOutput, vppErr := vppCmd.CombinedOutput()
		if vppErr != nil {
			fmt.Printf("Error adding DNS to VPP: %v\n", vppErr)
			if len(vppOutput) > 0 {
				fmt.Print(string(vppOutput))
			}
		} else if len(vppOutput) > 0 {
			fmt.Print(string(vppOutput))
		}

		resolvConf := "/etc/resolv.conf"
		data, err := os.ReadFile(resolvConf)
		if err != nil {
			fmt.Printf("Warning: Could not read %s: %v\n", resolvConf, err)
			return
		}

		content := string(data)
		targetLine := "nameserver " + ipAddress

		if strings.Contains(content, targetLine) {
			fmt.Printf("DNS nameserver %s already in %s\n", ipAddress, resolvConf)
			return
		}

		if !strings.HasSuffix(content, "\n") && len(content) > 0 {
			content += "\n"
		}
		content += targetLine + "\n"

		err = os.WriteFile(resolvConf, []byte(content), 0644)
		if err != nil {
			fmt.Printf("Warning: Could not update %s: %v\n", resolvConf, err)
		} else {
			auditLogConfig(fmt.Sprintf("Added DNS nameserver %s", ipAddress))
		}
	}

	hasUnsavedChanges = true
}

func executeVPP(args []string) {
	if len(args) > 0 && (args[0] == "ping" || args[0] == "monitor") {
		cmd := exec.Command("vppctl", args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		if err != nil {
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
		if len(output) == 0 {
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
		printWithPager(cleaned)
	}

	if err != nil {
		lastCommandFailed = true
		if len(output) == 0 {
			fmt.Printf("Error executing BIRD command: %v\n", err)
		}
	}
}

func executeFloofOS(line string) {
	args := strings.Fields(line)
	if len(args) == 0 {
		return
	}

	switch args[0] {
	case "commit":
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
				fmt.Println("Error: Confirmation timeout must be between 1 and 60 minutes")
				return
			}

			confirmMinutes = minutes
		}

		var commitComment string
		if len(args) >= 3 && args[1] == "comment" {
			commitComment = strings.Trim(args[2], "\"")
		}

		commitSucceeded := false
		if confirmMinutes > 0 {
			if scheduleErr := scheduleCommitConfirm(confirmMinutes); scheduleErr != nil {
				fmt.Printf("Error: Could not schedule the rollback timer: %v\n", scheduleErr)
				fmt.Println("Nothing was applied")
				return
			}

			defer func() {
				if !commitSucceeded {
					cancelCommitConfirm()
				}
			}()
		}

		if configSession.Open() && !applyCandidate() {
			return
		}

		reloadStaticRoutes()

		if isBGPConfigured() {
			yamlContent, err := generatePathvectorYAML()
			if err != nil {
				fmt.Printf("Error: Failed to generate pathvector.yml: %v\n", err)
			} else {
				if _, err := os.Stat(pathvectorFile); err == nil {
					backupFile := pathvectorFile + ".bak"
					os.Rename(pathvectorFile, backupFile)
				}
				if err := os.WriteFile(pathvectorFile, []byte(yamlContent), 0644); err != nil {
					fmt.Printf("Error: Failed to write pathvector.yml: %v\n", err)
				} else if err := saveBGPState(); err != nil {
					fmt.Printf("Warning: Failed to save BGP state: %v\n", err)
				}
			}
		}

		if hasBGPPeersReady() {
			pvCmd := exec.Command("bash", "-c", "pathvector generate 2>&1")
			pvOutput, pvErr := pvCmd.CombinedOutput()
			if pvErr != nil {
				outputStr := string(pvOutput)
				lines := strings.Split(outputStr, "\n")
				var errorLines []string
				for _, line := range lines {
					if strings.Contains(line, "level=info") || strings.Contains(line, "level=debug") {
						continue
					}
					if strings.TrimSpace(line) == "" {
						continue
					}
					errorLines = append(errorLines, line)
				}
				if len(errorLines) > 0 {
					fmt.Println("Warning: pathvector generate had issues:")
					for _, errLine := range errorLines {
						fmt.Printf("  %s\n", errLine)
					}
				}
			}
		}

		warnAbsentInterfaceConfig()

		writeCmd := exec.Command("bash", "-c", "/etc/vppcfg/.venv/bin/vppcfg dump -o /etc/vpp/dataplane.yaml")
		writeOutput, writeErr := writeCmd.CombinedOutput()
		if writeErr != nil {
			fmt.Printf("Error: vppcfg dump failed: %v\n", writeErr)
			if len(writeOutput) > 0 {
				fmt.Print(string(writeOutput))
			}
			return
		}

		fmt.Println("Validating configuration...")
		checkCmd := exec.Command("bash", "-c", "/etc/vppcfg/.venv/bin/vppcfg check -c /etc/vpp/dataplane.yaml")
		checkOutput, checkErr := checkCmd.CombinedOutput()
		if checkErr != nil {
			fmt.Printf("Error: Configuration validation failed:\n")
			if len(checkOutput) > 0 {
				fmt.Print(string(checkOutput))
			}
			return
		}

		commitCmd := exec.Command("bash", "-c", "/etc/vppcfg/.venv/bin/vppcfg plan --novpp -c /etc/vpp/dataplane.yaml -o /etc/vpp/config/vppcfg.vpp")
		commitOutput, commitErr := commitCmd.CombinedOutput()
		if commitErr != nil {
			fmt.Printf("Error: vppcfg plan failed:\n")
			if len(commitOutput) > 0 {
				fmt.Print(string(commitOutput))
			}
			return
		}

		if err := saveTailCommands(); err != nil {
			fmt.Printf("Warning: Could not save tail.vpp: %v\n", err)
		}

		createAutoBackup(commitComment)

		hasUnsavedChanges = false
		resetHelpCache()
		recordPathvectorDigest()
		if configSession.Open() {
			configSession.Committed(renderRunningConfig())
		}

		commitSucceeded = true
		auditLogCommit("Configuration committed")

		if confirmMinutes > 0 {
			fmt.Printf("commit complete, confirmation required within %d minutes\n", confirmMinutes)
			fmt.Println("run 'commit' to confirm, otherwise the previous configuration is restored")
			return
		}

		if cancelCommitConfirm() {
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
			if configSession.Open() {
				configSession.Discard()
				hasUnsavedChanges = false
			}
			fmt.Println("candidate configuration discarded")
			return
		}

		if args[1] == "?" {
			showRollbackHelp()
			return
		}

		var rollbackNum int
		_, err := fmt.Sscanf(args[1], "%d", &rollbackNum)
		if err != nil || rollbackNum < 0 || rollbackNum > 49 {
			fmt.Println("Error: Invalid rollback number (use 0-49)")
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
		} else if args[1] == "all" {
			if len(args) >= 3 && args[2] == "logging" {
				if len(args) == 4 && args[3] == "enable" {
					setLogGlobalEnable()
				} else if args[3] == "disable" && len(args) == 4 {
					setLogGlobalDisable()
				} else if args[3] == "disable" && len(args) == 5 && args[4] == "confirm" {
					setLogGlobalDisableConfirmed()
				} else {
					fmt.Println("Usage: set all logging <enable|disable [confirm]>")
				}
			} else if len(args) >= 3 {
				fmt.Printf("unknown input `%s?'\n", args[2])
			} else {
				fmt.Println("Usage: set all logging <enable|disable>")
			}
		} else if args[1] == "bgp" {
			if len(args) >= 3 && args[2] == "logging" {
				if len(args) == 4 && args[3] == "enable" {
					setLogBGPEnable()
				} else if len(args) == 4 && args[3] == "disable" {
					setLogBGPDisable()
				} else {
					fmt.Println("Usage: set bgp logging <enable|disable>")
				}
			} else {
				handleBGPCommand(args)
			}
		} else if args[1] == "system" {
			if len(args) == 4 && args[2] == "logging" && args[3] == "enable" {
				setLogSystemEnable()
			} else if len(args) == 4 && args[2] == "logging" && args[3] == "disable" {
				setLogSystemDisable()
			} else if len(args) >= 3 && args[2] != "logging" {
				fmt.Printf("unknown input `%s?'\n", args[2])
			} else {
				fmt.Println("Usage: set system logging <enable|disable>")
			}
		} else if args[1] == "security" {
			handleSecuritySetCommands(args[2:])
		} else if args[1] == "service" {
			handleServiceSetCommands(args[2:])
		} else {
			fmt.Printf("unknown input `%s?'\n", args[1])
		}

	case "create":
		if len(args) >= 2 && args[1] == "user" {
			if len(args) < 4 || args[2] == "" {
				fmt.Println("Usage: create user <username> password <password> [ssh-key <public-key>]")
				return
			}
			if args[3] != "password" || len(args) < 5 {
				fmt.Println("Usage: create user <username> password <password> [ssh-key <public-key>]")
				return
			}

			username := args[2]
			password := strings.Trim(args[4], "\"")

			var sshKey string
			if len(args) >= 7 && args[5] == "ssh-key" {
				sshKey = strings.Trim(strings.Join(args[6:], " "), "\"")
			}

			createSimpleUserWithKey(username, password, sshKey)
		} else if len(args) >= 3 && args[1] == "wireguard" && args[2] == "keypair" {
			var keypairName string
			if len(args) >= 5 && args[3] == "name" {
				keypairName = args[4]
			}
			createWireguardKeypair(keypairName)
		} else {
			fmt.Println("Usage: create user <username> password <password> [ssh-key <public-key>]")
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
			showSystemLog(args[3:])
		} else if len(args) == 3 && args[1] == "system" && args[2] == "commit" {
			showCommitHistory()
		} else if len(args) == 3 && args[1] == "system" && args[2] == "time" {
			showSystemTime()
		} else if len(args) == 2 && args[1] == "system" {
			showSystem()
		} else if len(args) == 2 && args[1] == "resource" {
			showResource()
		} else if len(args) == 2 && args[1] == "users" {
			showUsers()
		} else if len(args) >= 2 && args[1] == "bgp" {
			showBGPCommand(args[2:])
		} else if len(args) == 4 && args[1] == "traffic" && args[2] == "interface" {
			showTrafficInterface(args[3])
		} else if len(args) == 3 && args[1] == "wireguard" && args[2] == "keypairs" {
			showWireguardKeypairs()
		} else if len(args) == 4 && args[1] == "wireguard" && args[2] == "keypair" {
			showWireguardKeypair(args[3])
		} else if len(args) >= 2 && args[1] == "security" {
			handleSecurityShowCommands(args[2:])
		} else if len(args) >= 2 && args[1] == "service" {
			handleServiceShowCommands(args[2:])
		} else {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		}

	case "delete":
		if len(args) >= 2 && args[1] == "user" {
			if len(args) < 3 {
				fmt.Println("Usage: delete user <username>")
				return
			}
			deleteSystemUser(args[2])
		} else if len(args) >= 4 && args[1] == "wireguard" && args[2] == "keypair" {
			deleteWireguardKeypair(args[3])
		} else if len(args) >= 2 && args[1] == "security" {
			handleSecurityDeleteCommands(args[2:])
		} else if len(args) >= 2 && args[1] == "service" {
			handleServiceDeleteCommands(args[2:])
		} else if len(args) >= 2 && args[1] == "bgp" {
			handleBGPCommand(args)
		} else if len(args) == 2 && args[1] == "hostname" {
			setHostname(defaultHostname)
		} else if len(args) >= 2 && args[1] == "system" {
			handleSystemDeleteCommands(args[2:])
		} else {
			fmt.Println("Usage: delete user <username> | delete hostname | delete system ... | delete security ... | delete service ... | delete bgp ...")
		}

	case "edit":
		if len(args) >= 3 && args[1] == "bgp" && args[2] == "raw" {
			editBGPConfigRaw()
		} else {
			fmt.Println("Usage: edit bgp raw")
		}

	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func createSimpleUser(username, password string) {
	createSimpleUserWithKey(username, password, "")
}

func createSimpleUserWithKey(username, password, sshKey string) {
	if username == "" {
		fmt.Println("Error: Invalid username (cannot be empty)")
		return
	}

	if !isPasswordHash(password) && len(password) < 4 {
		fmt.Println("Error: Password must be at least 4 characters")
		return
	}

	if username == "root" {
		createSystemUser(username, password, PrivilegeAdmin)

		if sshKey != "" {
			if err := security.AddSSHKey(username, sshKey); err != nil {
				fmt.Printf("Warning: Failed to add SSH key: %v\n", err)
			} else {
				fmt.Println("SSH public key added for root")
				auditLogInfo("Added SSH key for root")
			}
		}
		return
	}

	createSystemUser(username, password, PrivilegeAdmin)

	if sshKey != "" {
		if err := security.AddSSHKey(username, sshKey); err != nil {
			fmt.Printf("Warning: Failed to add SSH key: %v\n", err)
			fmt.Println("User created successfully, but SSH key setup failed")
		} else {
			fmt.Printf("SSH public key added for user '%s'\n", username)
			auditLogInfo(fmt.Sprintf("Added SSH key for user: %s", username))
		}
	}
}

func createSystemUser(username, password string, privilege UserPrivilege) {
	if username == "root" {
		fmt.Println("Updating root password...")
		if err := setUnixPassword("root", password); err != nil {
			fmt.Printf("Error: Failed to update root password: %v\n", err)
			return
		}
		auditLogConfig("Updated root password")
		fmt.Println("Root password updated successfully")
		return
	}

	fmt.Printf("Creating user '%s'...\n", username)

	checkCmd := exec.Command("id", username)
	userExists := (checkCmd.Run() == nil)

	if userExists {
		fmt.Printf("User '%s' already exists, updating password...\n", username)

		if err := setUnixPassword(username, password); err != nil {
			fmt.Printf("Warning: Failed to update password: %v\n", err)
		}
	} else {
		useraddCmd := exec.Command("useradd", "-m", "-s", "/bin/bash", username)
		if err := useraddCmd.Run(); err != nil {
			fmt.Printf("Error: Failed to create user account: %v\n", err)
			return
		}

		if err := setUnixPassword(username, password); err != nil {
			fmt.Printf("Error: Failed to set password: %v\n", err)
			return
		}
	}

	bashrcContent := `
# FloofCTL Auto-launch
if [[ -t 0 && -z "$FLOOFCTL_SHELL" ]]; then
    if [ -x /usr/local/bin/cli ]; then
        /usr/local/bin/cli || echo "CLI exited, returning to shell"
    fi
fi
`
	homeDir := fmt.Sprintf("/home/%s", username)
	bashrcPath := fmt.Sprintf("%s/.bashrc", homeDir)

	existingContent := ""
	if data, err := os.ReadFile(bashrcPath); err == nil {
		existingContent = string(data)
	}

	lines := strings.Split(existingContent, "\n")
	var newLines []string
	skipFloofCTL := false
	for _, line := range lines {
		if strings.Contains(line, "# FloofCTL Auto-launch") {
			skipFloofCTL = true
			continue
		}
		if skipFloofCTL {
			if strings.TrimSpace(line) == "fi" {
				skipFloofCTL = false
			}
			continue
		}
		newLines = append(newLines, line)
	}

	newContent := strings.Join(newLines, "\n")
	newContent = strings.TrimSpace(newContent) + "\n" + bashrcContent

	if err := os.WriteFile(bashrcPath, []byte(newContent), 0644); err != nil {
		fmt.Printf("Warning: Failed to update .bashrc: %v\n", err)
	} else {
		exec.Command("chown", fmt.Sprintf("%s:%s", username, username), bashrcPath).Run()
	}

	sudoersContent := fmt.Sprintf("# FloofOS CLI sudoers for %s\n", username)
	sudoersContent += fmt.Sprintf("%s ALL=(ALL) NOPASSWD: /sbin/ip netns exec dataplane /usr/bin/floof-cli *\n", username)
	sudoersContent += fmt.Sprintf("%s ALL=(ALL) NOPASSWD: /sbin/ip netns exec dataplane /usr/bin/floof-cli\n", username)
	sudoersContent += fmt.Sprintf("%s ALL=(ALL) NOPASSWD: /usr/bin/vppctl *\n", username)
	sudoersContent += fmt.Sprintf("%s ALL=(ALL) NOPASSWD: /usr/sbin/birdc *\n", username)
	sudoersContent += fmt.Sprintf("%s ALL=(ALL) NOPASSWD: /etc/vppcfg/.venv/bin/vppcfg *\n", username)

	sudoersFile := fmt.Sprintf("/etc/sudoers.d/cli-%s", username)
	if err := os.WriteFile(sudoersFile, []byte(sudoersContent), 0440); err != nil {
		fmt.Printf("Warning: Failed to create sudoers file: %v\n", err)
	}

	db, err := loadUsers()
	if err != nil {
		fmt.Printf("Error: Failed to load user database: %v\n", err)
		return
	}

	found := false
	for i, u := range db.Users {
		if u.Username == username {
			db.Users[i].Privilege = privilege
			found = true
			break
		}
	}

	if !found {
		newUser := User{
			Username:  username,
			Privilege: privilege,
			Created:   systemNow().Format("2006-01-02 15:04:05"),
		}
		db.Users = append(db.Users, newUser)
	}

	if err := saveUsers(db); err != nil {
		fmt.Printf("Error: Failed to save user database: %v\n", err)
		return
	}

	auditLogConfig(fmt.Sprintf("Created user '%s'", username))
	fmt.Printf("User '%s' created successfully\n", username)
	fmt.Println("User will automatically enter CLI on next login")
}

func deleteSystemUser(username string) {

	if username == "root" {
		fmt.Println("Error: Cannot delete root user")
		return
	}

	if currentUser != nil && username == currentUser.Username {
		fmt.Println("Error: Cannot delete currently logged-in user")
		return
	}

	db, err := loadUsers()
	if err != nil {
		fmt.Printf("Error: Failed to load user database: %v\n", err)
		return
	}

	found := false
	newUsers := []User{}
	for _, u := range db.Users {
		if u.Username == username {
			found = true
			continue
		}
		newUsers = append(newUsers, u)
	}

	accountExists := exec.Command("id", username).Run() == nil
	if !found && !accountExists {
		fmt.Printf("Error: User '%s' does not exist\n", username)
		return
	}

	if found {
		db.Users = newUsers
		if err := saveUsers(db); err != nil {
			fmt.Printf("Error: Failed to save user database: %v\n", err)
			return
		}
	}

	os.Remove(fmt.Sprintf("/etc/sudoers.d/cli-%s", username))

	if accountExists {
		if err := exec.Command("userdel", "-r", username).Run(); err != nil {
			fmt.Printf("Error: Failed to delete user '%s'\n", username)
			return
		}
	}

	auditLogConfig(fmt.Sprintf("Deleted user '%s'", username))
	fmt.Printf("User '%s' deleted successfully\n", username)
}

type cliUserEntry struct {
	Username  string
	Home      string
	HasSSHKey bool
	LastLogin string
	Created   string
}

func listCLIUsers() []cliUserEntry {
	created := make(map[string]string)
	if db, err := loadUsers(); err == nil {
		for _, u := range db.Users {
			created[u.Username] = u.Created
		}
	}

	var entries []cliUserEntry
	passwdData, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return entries
	}

	for _, line := range strings.Split(string(passwdData), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		username := parts[0]
		uid, convErr := strconv.Atoi(parts[2])
		if convErr != nil {
			continue
		}
		if uid != 0 && uid < 1000 {
			continue
		}
		if username == "nobody" || username == "nogroup" {
			continue
		}
		switch parts[6] {
		case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false":
			continue
		}

		entry := cliUserEntry{Username: username, Home: parts[5]}
		if data, keyErr := os.ReadFile(parts[5] + "/.ssh/authorized_keys"); keyErr == nil {
			entry.HasSSHKey = strings.TrimSpace(string(data)) != ""
		}
		entry.LastLogin = lastLoginOf(username)
		if c, ok := created[username]; ok {
			entry.Created = c
		} else if uid == 0 {
			entry.Created = "system"
		} else {
			entry.Created = "-"
		}
		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Username == "root" {
			return true
		}
		if entries[j].Username == "root" {
			return false
		}
		return entries[i].Username < entries[j].Username
	})
	return entries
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

func listCLIUsernames() []string {
	var names []string
	for _, entry := range listCLIUsers() {
		if entry.Username == "root" {
			continue
		}
		names = append(names, entry.Username)
	}
	return names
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
	entries := listCLIUsers()
	if len(entries) == 0 {
		fmt.Println("No users configured")
		return
	}

	var output strings.Builder
	output.WriteString(fmt.Sprintf("%-20s %-8s %-20s %s\n", "Username", "SSH Key", "Last Login", "Created"))
	for _, entry := range entries {
		sshKey := "no"
		if entry.HasSSHKey {
			sshKey = "yes"
		}
		output.WriteString(fmt.Sprintf("%-20s %-8s %-20s %s\n", entry.Username, sshKey, entry.LastLogin, entry.Created))
	}

	if currentUser != nil {
		output.WriteString(fmt.Sprintf("\nCurrent user: %s\n", currentUser.Username))
	}

	printWithPager(output.String())
}

func showSystemLog(args []string) {
	if !isLoggingSystemEnabled() {
		fmt.Println("Audit logging is disabled")
		fmt.Println("Use 'set system logging enable' to resume recording")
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
				fmt.Println("Usage: show system logging last <lines>")
				return
			}
			n, err := strconv.Atoi(args[1])
			if err != nil || n <= 0 {
				fmt.Printf("Error: Invalid line count '%s'\n", args[1])
				return
			}
			lines = n
		case "user":
			if len(args) != 2 {
				fmt.Println("Usage: show system logging user <username>")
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
		fmt.Println("BGP logging is disabled")
		fmt.Println("Use 'set log bgp enable' to view BGP logs")
		return
	}

	syslogPath := "/var/log/syslog"

	if _, err := os.Stat(syslogPath); os.IsNotExist(err) {
		fmt.Println("No BGP logs found")
		return
	}

	lines := 100
	matchPattern := ""
	pipeMode := false

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "last":
			if i+1 >= len(args) {
				fmt.Println("Usage: show bgp logging last <lines>")
				return
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 {
				fmt.Printf("Error: Invalid line count '%s'\n", args[i+1])
				return
			}
			lines = n
			i++
		case "|":
			pipeMode = true
		case "match":
			if !pipeMode || i+1 >= len(args) {
				fmt.Println("Usage: show bgp logging [last <lines>] | match <pattern>")
				return
			}
			matchPattern = args[i+1]
			i++
		default:
			fmt.Printf("unknown input `%s?'\n", args[i])
			return
		}
	}

	file, err := os.Open(syslogPath)
	if err != nil {
		fmt.Printf("Error reading syslog: %v\n", err)
		return
	}
	defer file.Close()

	var matched []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(strings.ToLower(line), "bird") {
			continue
		}
		if matchPattern != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(matchPattern)) {
			continue
		}
		matched = append(matched, line)
		if len(matched) > lines {
			matched = matched[1:]
		}
	}

	if len(matched) == 0 {
		fmt.Println("No BGP log entries found")
		return
	}

	type logEntry struct {
		timestamp string
		source    string
		message   string
	}

	var entries []logEntry
	for _, line := range matched {
		var entry logEntry
		entry.source = "BIRD"

		if len(line) > 25 && line[4] == '-' && line[10] == 'T' {
			tEnd := strings.Index(line, " ")
			if tEnd > 0 {
				if ts, err := time.Parse(time.RFC3339Nano, line[:tEnd]); err == nil {
					entry.timestamp = ts.Format("2006-01-02 15:04:05")
					rest := line[tEnd+1:]
					if idx := strings.Index(rest, ": "); idx >= 0 {
						entry.message = rest[idx+2:]
					} else {
						entry.message = rest
					}
					entries = append(entries, entry)
					continue
				}
			}
		}

		if len(line) > 15 {
			monthStr := line[:15]
			currentYear := time.Now().Year()
			if ts, err := time.Parse("Jan  2 15:04:05", monthStr); err == nil {
				ts = ts.AddDate(currentYear, 0, 0)
				entry.timestamp = ts.Format("2006-01-02 15:04:05")
				rest := line[16:]
				if idx := strings.Index(rest, ": "); idx >= 0 {
					entry.message = rest[idx+2:]
				} else {
					entry.message = rest
				}
				entries = append(entries, entry)
				continue
			}
		}

		entry.timestamp = ""
		entry.message = line
		entries = append(entries, entry)
	}

	var output strings.Builder
	output.WriteString(fmt.Sprintf("BGP Logging (last %d entries):\n\n", lines))
	output.WriteString(fmt.Sprintf("%-24s %-8s %s\n", "Date/Time", "Source", "Message"))
	for _, e := range entries {
		if e.timestamp != "" {
			output.WriteString(fmt.Sprintf("%-24s %-8s %s\n", e.timestamp, e.source, e.message))
		} else {
			output.WriteString(fmt.Sprintf("%s\n", e.message))
		}
	}

	printWithPager(output.String())
}

var renderFullConfig = false

func showConfiguration() {
	printWithPager(buildConfiguration())
}

func showFullConfiguration() {
	previous := renderFullConfig
	renderFullConfig = true
	output := buildConfiguration()
	renderFullConfig = previous

	printWithPager(output)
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

	return append(statements, readStaticRoutes()...)
}

func buildConfiguration() string {
	var output strings.Builder

	floofVersion := "1.0"
	osReleaseData, err := os.ReadFile("/etc/os-release")
	if err == nil {
		lines := strings.Split(string(osReleaseData), "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "VERSION=") {
				floofVersion = strings.Trim(strings.TrimPrefix(line, "VERSION="), "\"")
				break
			}
		}
	}

	lastCommitTime := "never"
	lastCommitUser := "unknown"
	rollback0 := "/etc/floofos-config/commits/0"
	if info, err := os.Stat(rollback0); err == nil {
		lastCommitTime = info.ModTime().In(systemZone()).Format("2006-01-02 15:04:05-07:00")
		if logData, err := os.ReadFile("/var/log/floofos-audit.log"); err == nil {
			logLines := strings.Split(string(logData), "\n")
			for i := len(logLines) - 1; i >= 0; i-- {
				if strings.Contains(logLines[i], "[COMMIT]") {
					parts := strings.Split(logLines[i], " ")
					for _, p := range parts {
						if strings.HasPrefix(p, "user=") {
							lastCommitUser = strings.TrimPrefix(p, "user=")
							break
						}
					}
					break
				}
			}
		}
		if lastCommitUser == "unknown" {
			if currentUser, err := user.Current(); err == nil {
				lastCommitUser = currentUser.Username
			}
		}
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
	systemEnabled := true
	if logData, err := os.ReadFile("/etc/floofctl/log.conf"); err == nil {
		lines := strings.Split(string(logData), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "LOGGING_SYSTEM_ENABLED=") {
				systemEnabled = strings.TrimPrefix(line, "LOGGING_SYSTEM_ENABLED=") == "true"
			}
		}
	}
	if systemEnabled {
		systemLines = append(systemLines, "set system logging enable")
	} else {
		systemLines = append(systemLines, "set system logging disable")
	}
	if len(systemLines) > 0 {
		for _, l := range systemLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

	globalEnabled := true
	if logData, err := os.ReadFile("/etc/floofctl/log.conf"); err == nil {
		lines := strings.Split(string(logData), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "LOGGING_GLOBAL_ENABLED=") {
				globalEnabled = strings.TrimPrefix(line, "LOGGING_GLOBAL_ENABLED=") == "true"
			}
		}
	}
	if globalEnabled {
		output.WriteString("set all logging enable\n")
	} else {
		output.WriteString("set all logging disable\n")
	}
	output.WriteString("!\n")

	if passwdData, err := os.ReadFile("/etc/passwd"); err == nil {
		lines := strings.Split(string(passwdData), "\n")
		userLines := []string{}
		for _, line := range lines {
			if line == "" {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 7 {
				continue
			}
			username := parts[0]
			uidStr := parts[2]
			shell := parts[6]

			uidNum, err := strconv.Atoi(uidStr)
			if err != nil || uidNum < 1000 {
				continue
			}
			if username == "nobody" || username == "nogroup" || username == "nfsnobody" {
				continue
			}
			if shell == "/usr/sbin/nologin" || shell == "/bin/false" || shell == "/sbin/nologin" {
				continue
			}

			hash := readShadowHash(username)
			if hash == "" {
				hash = "*"
			}
			userLines = append(userLines, fmt.Sprintf("create user %s password \"%s\"", username, hash))
			for _, key := range readAuthorizedKeys(parts[5]) {
				userLines = append(userLines, fmt.Sprintf("set service ssh key %s \"%s\"", username, key))
			}
		}
		if len(userLines) > 0 {
			for _, l := range userLines {
				output.WriteString(l + "\n")
			}
			output.WriteString("!\n")
		}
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

	if len(pendingTailCommands) > 0 {
		tailGroups := make(map[string][]string)
		tailGroupOrder := []string{}
		for cmd := range pendingTailCommands {
			parts := strings.Fields(cmd)
			var prefix string
			if len(parts) >= 2 {
				prefix = parts[0] + " " + parts[1]
			} else if len(parts) == 1 {
				prefix = parts[0]
			} else {
				continue
			}
			if _, exists := tailGroups[prefix]; !exists {
				tailGroupOrder = append(tailGroupOrder, prefix)
			}
			tailGroups[prefix] = append(tailGroups[prefix], cmd)
		}
		for _, prefix := range tailGroupOrder {
			for _, cmd := range tailGroups[prefix] {
				output.WriteString(cmd + "\n")
			}
			output.WriteString("!\n")
		}
	}

	if routes := readStaticRoutes(); len(routes) > 0 {
		for _, route := range routes {
			output.WriteString(route + "\n")
		}
		output.WriteString("!\n")
	}

	bgpEnabled := true
	if logData, err := os.ReadFile("/etc/floofctl/log.conf"); err == nil {
		lines := strings.Split(string(logData), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "LOGGING_BGP_ENABLED=") {
				bgpEnabled = strings.TrimPrefix(line, "LOGGING_BGP_ENABLED=") == "true"
			}
		}
	}

	bgpConfigStr := getBGPConfigForShowConfiguration()
	if bgpConfigStr != "" {
		output.WriteString(bgpConfigStr)
	}
	if bgpEnabled {
		output.WriteString("set bgp logging enable\n")
	} else {
		output.WriteString("set bgp logging disable\n")
	}
	output.WriteString("!\n")

	securityLines := []string{}
	firewallEnabled := false
	cmd := exec.Command("systemctl", "is-active", "nftables-dataplane.service")
	if cmdOutput, err := cmd.CombinedOutput(); err == nil && strings.TrimSpace(string(cmdOutput)) == "active" {
		firewallEnabled = true
	}

	if firewallEnabled {
		securityLines = append(securityLines, "set security firewall enable")
		nftCmd := exec.Command("nft", "list", "table", "inet", "floofos")
		if nftOutput, err := nftCmd.CombinedOutput(); err == nil {
			rules := parseFirewallRulesForConfig(string(nftOutput))
			securityLines = append(securityLines, rules...)
		}
	} else {
		securityLines = append(securityLines, "set security firewall disable")
	}

	fail2banCmd := exec.Command("systemctl", "is-active", "fail2ban")
	if fail2banOutput, err := fail2banCmd.CombinedOutput(); err == nil && strings.TrimSpace(string(fail2banOutput)) == "active" {
		securityLines = append(securityLines, "set security fail2ban enable")
	} else {
		securityLines = append(securityLines, "set security fail2ban disable")
	}

	if len(securityLines) > 0 {
		for _, l := range securityLines {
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

	if len(sshLines) > 0 {
		for _, l := range sshLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

	snmpdActive := false
	cmd = exec.Command("systemctl", "is-active", "snmpd-dataplane.service")
	if cmdOutput, err := cmd.CombinedOutput(); err == nil && strings.TrimSpace(string(cmdOutput)) == "active" {
		snmpdActive = true
	}

	if snmpdActive {
		snmpLines := []string{"set service snmp enable"}

		snmpCommunity := "public"
		snmpLocation := ""
		snmpContact := ""

		if snmpData, err := os.ReadFile("/etc/snmp/snmpd-dataplane.conf"); err == nil {
			lines := strings.Split(string(snmpData), "\n")
			for _, line := range lines {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "#") || trimmed == "" {
					continue
				}
				if strings.HasPrefix(trimmed, "rocommunity ") {
					parts := strings.Fields(trimmed)
					if len(parts) >= 2 {
						snmpCommunity = parts[1]
					}
				}
				if strings.HasPrefix(trimmed, "syslocation ") {
					snmpLocation = strings.TrimPrefix(trimmed, "syslocation ")
				}
				if strings.HasPrefix(trimmed, "syscontact ") {
					snmpContact = strings.TrimPrefix(trimmed, "syscontact ")
				}
			}
		}

		if renderFullConfig || snmpCommunity != "public" {
			snmpLines = append(snmpLines, fmt.Sprintf("set service snmp community %s", snmpCommunity))
		}
		if snmpLocation != "" {
			snmpLines = append(snmpLines, fmt.Sprintf("set service snmp location %s", snmpLocation))
		}
		if snmpContact != "" {
			snmpLines = append(snmpLines, fmt.Sprintf("set service snmp contact %s", snmpContact))
		}

		for _, l := range snmpLines {
			output.WriteString(l + "\n")
		}
		output.WriteString("!\n")
	}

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

	for _, file := range []string{"/etc/vpp/config/head.vpp", "/etc/vpp/config/vppcfg.vpp"} {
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
			if strings.HasPrefix(trimmed, "comment {") {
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

func parseFirewallRulesForConfig(rulesetStr string) []string {
	var rules []string

	lines := strings.Split(rulesetStr, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)

		if !strings.Contains(line, "accept") && !strings.Contains(line, "drop") {
			continue
		}

		if strings.Contains(line, "type filter hook") ||
			strings.Contains(line, "policy") ||
			strings.Contains(line, "iif") ||
			strings.Contains(line, "counter log prefix") ||
			strings.Contains(line, "ct state established") ||
			strings.Contains(line, "ct state invalid") {
			continue
		}

		if strings.Contains(line, `comment "system-`) {
			continue
		}

		commentRegex := regexp.MustCompile(`comment "([^"]+)"`)
		matches := commentRegex.FindStringSubmatch(line)
		if len(matches) < 2 {
			continue
		}
		ruleName := matches[1]

		protocol := ""
		if strings.Contains(line, "tcp dport") {
			protocol = "tcp"
		} else if strings.Contains(line, "udp dport") {
			protocol = "udp"
		}

		port := ""
		portRegex := regexp.MustCompile(`(tcp|udp) dport (\d+)`)
		if portMatches := portRegex.FindStringSubmatch(line); len(portMatches) > 2 {
			port = portMatches[2]
		}

		srcAddress := ""
		srcRegex := regexp.MustCompile(`ip saddr ([0-9./]+)`)
		if srcMatches := srcRegex.FindStringSubmatch(line); len(srcMatches) > 1 {
			srcAddress = srcMatches[1]
		}

		action := "accept"
		if strings.Contains(line, "drop") {
			action = "drop"
		}

		if protocol != "" && port != "" {
			configLine := fmt.Sprintf("set security firewall rule %s protocol %s port %s", ruleName, protocol, port)
			if srcAddress != "" && srcAddress != "0.0.0.0/0" {
				configLine += fmt.Sprintf(" src-address %s", srcAddress)
			}
			configLine += fmt.Sprintf(" action %s", action)
			rules = append(rules, configLine)
		}
	}

	return rules
}

func editBGPConfigRaw() {
	if !configSession.Open() {
		configSession.Begin(renderRunningConfig())
	}

	scratch := filepath.Join(filepath.Dir(config.CandidateFile), "candidate-pathvector.yml")

	yamlContent, err := renderCandidateBGPYAML()
	if err != nil {
		fmt.Printf("Error: Could not render BGP configuration: %v\n", err)
		return
	}

	if err := os.MkdirAll(filepath.Dir(scratch), 0755); err != nil {
		fmt.Printf("Error: Could not create scratch directory: %v\n", err)
		return
	}

	if strings.TrimSpace(yamlContent) == "" {
		yamlContent = bgpRawSkeleton
	}

	if err := os.WriteFile(scratch, []byte(yamlContent), 0600); err != nil {
		fmt.Printf("Error: Could not write scratch file: %v\n", err)
		return
	}

	cmd := exec.Command("micro", scratch)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		fmt.Printf("Error opening editor: %v\n", err)
		return
	}

	edited, err := os.ReadFile(scratch)
	if err != nil {
		fmt.Printf("Error: Could not read scratch file: %v\n", err)
		return
	}

	statements, err := bgpStatementsFromYAML(edited)
	if err != nil {
		fmt.Printf("Error: Could not parse edited configuration: %v\n", err)
		fmt.Println("The candidate configuration was left unchanged")
		return
	}

	var kept []string
	for _, statement := range configSession.Candidate() {
		if !strings.HasPrefix(statement, "set bgp ") {
			kept = append(kept, statement)
		}
	}

	configSession.Replace(append(kept, statements...))
	hasUnsavedChanges = configSession.Count() > 0

	if reparsed, renderErr := renderCandidateBGPYAML(); renderErr == nil {
		if dropped := droppedYAMLKeys(edited, []byte(reparsed)); len(dropped) > 0 {
			fmt.Println("warning: these settings are not modelled by floofctl and were dropped:")
			for _, key := range dropped {
				fmt.Printf("  %s\n", key)
			}
		}
	}

	fmt.Printf("%d pending changes, run 'commit' to apply\n", configSession.Count())
}

const bgpRawSkeleton = `# No BGP configuration yet. Paste or edit a pathvector configuration here.
# Saving this file unchanged leaves the BGP section empty.
#
# asn: 65000
# router-id: 10.0.0.1
#
# peers:
#   transit-a:
#     asn: 65001
#     neighbors:
#       - 192.0.2.1
`

func withScratchBGPConfig(run func() error) error {
	saved := bgpConfig
	savedFrozen := bgpStateFrozen

	resetBGPConfig()
	bgpStateFrozen = true

	err := run()

	bgpConfig = saved
	bgpStateFrozen = savedFrozen
	return err
}

func renderCandidateBGPYAML() (string, error) {
	var rendered string

	err := withScratchBGPConfig(func() error {
		previous := applyingCommit
		applyingCommit = true

		captureOutput(func() {
			for _, statement := range configSession.Candidate() {
				if !strings.HasPrefix(statement, "set bgp ") {
					continue
				}
				handleBGPCommand(strings.Fields(statement))
			}
		})

		applyingCommit = previous

		content, err := generatePathvectorYAML()
		if err != nil {
			return err
		}

		rendered = content
		return nil
	})

	return rendered, err
}

func sortedKeys(entries map[string]*BGPPeer) []string {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func bgpStatementsFromYAML(data []byte) ([]string, error) {
	var statements []string

	err := withScratchBGPConfig(func() error {
		if err := parsePathvectorData(data); err != nil {
			return err
		}

		statements = append(statements, getBGPConfigCommands()...)

		for _, name := range sortedKeys(bgpConfig.Templates) {
			statements = append(statements, getPolicyCommands(name, bgpConfig.Templates[name])...)
		}

		for _, name := range sortedKeys(bgpConfig.Peers) {
			statements = append(statements, getPeerCommands(name, bgpConfig.Peers[name])...)
		}

		return nil
	})

	return statements, err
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
		if args[1] == "user" || args[1] == "wireguard" {
			return true
		}
	}
	if firstWord == "delete" && len(args) >= 2 {
		if args[1] == "user" || args[1] == "security" || args[1] == "service" || args[1] == "wireguard" || args[1] == "bgp" {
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
			secondWord == "security" || secondWord == "service" ||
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
			secondWord == "system" || secondWord == "resource" || secondWord == "users" || secondWord == "log" ||
			secondWord == "security" || secondWord == "service" {
			return true
		}
		if secondWord == "traffic" && len(args) >= 4 && args[2] == "interface" {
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

	case "peer":
		if len(args) < 2 {
			fmt.Println("Usage: show bgp peer <name> [summary | advertised-routes | received-routes | rejected-routes]")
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

func parsePathvectorStatus(raw string) ([]bgpSession, string) {
	var sessions []bgpSession
	rpki := ""

	for _, line := range strings.Split(raw, "\n") {
		if strings.Contains(line, "level=") || strings.HasPrefix(strings.TrimSpace(line), "time=") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 7 || fields[0] == "PEER" {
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

		since := fields[6]
		lastSinceField := 6
		if strings.Contains(fields[6], "-") && len(fields) > 7 && strings.Contains(fields[7], ":") {
			since += " " + fields[7]
			lastSinceField = 7
		}

		session := bgpSession{
			peer:     fields[0],
			as:       fields[1],
			neighbor: fields[2],
			since:    since,
		}
		session.received, _ = strconv.Atoi(fields[4])
		session.advertised, _ = strconv.Atoi(fields[5])

		switch {
		case len(fields) > lastSinceField+1:
			session.state = strings.Join(fields[lastSinceField+1:], " ")
		case fields[3] == "up":
			session.state = "Up"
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
		"Received", "Advertised", "Uptime"))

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
		fmt.Printf("Error: pathvector status failed: %v\n", err)
		fmt.Println("Make sure pathvector is installed and BGP is configured")
		return nil, "", false
	}

	if message, failed := pathvectorFailure(raw); failed {
		if !isBGPConfigured() {
			return nil, "", true
		}
		fmt.Println("Error: pathvector could not read the BGP configuration")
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
	configured := 0
	if bgpConfig == nil {
		loadBGPState()
	}
	if bgpConfig != nil {
		if bgpConfig.Global.ASN > 0 {
			localAS = strconv.Itoa(bgpConfig.Global.ASN)
		}
		if bgpConfig.Global.RouterID != "" {
			routerID = bgpConfig.Global.RouterID
		}
		configured = len(bgpConfig.Peers)
	}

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
		fmt.Printf("Error: BIRD command failed: %v\n", err)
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

		cleaned := cleanBIRDOutput(string(detailOutput))
		allOutput.WriteString(cleaned)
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

	if len(args) >= 5 && args[0] == "clear" && args[1] == "bgp" && args[2] == "peer" {
		peerName := args[3]
		switch args[4] {
		case "soft":
			clearBGPPeerSoft(peerName)
			return true
		case "hard":
			clearBGPPeerHard(peerName)
			return true
		}
	}

	return false
}

func executeBIRDRaw(birdCmd string) (string, error) {
	cmdArgs := append([]string{"netns", "exec", "dataplane", "birdc"}, strings.Fields(birdCmd)...)
	cmd := exec.Command("ip", cmdArgs...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func showRouteOriginAS(asn string) {
	if _, err := strconv.Atoi(asn); err != nil {
		fmt.Printf("Error: Invalid ASN '%s' - must be a number\n", asn)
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
		fmt.Printf("Error: Invalid ASN '%s' - must be a number\n", asn)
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
			fmt.Println("Error: Invalid community format")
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
		fmt.Printf("Error: Invalid RPKI status '%s'\n", status)
		fmt.Println("  Valid options: valid, invalid, unknown")
		return
	}

	birdCmd := fmt.Sprintf("show route where (net.type = NET_IP4 && roa_check(rpki4, net, bgp_path.last) = %s) || (net.type = NET_IP6 && roa_check(rpki6, net, bgp_path.last) = %s) all", roaConst, roaConst)
	output, err := executeBIRDRaw(birdCmd)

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
		fmt.Printf("Error: Invalid ASN '%s' - must be a number\n", asn)
		return
	}

	roaTable := "rpki4"
	if strings.Contains(prefix, ":") {
		roaTable = "rpki6"
	}

	birdCmd := fmt.Sprintf("eval roa_check(%s, %s, %s)", roaTable, prefix, asn)
	output, err := executeBIRDRaw(birdCmd)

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
	} else {
		cleaned := cleanBIRDOutput(result)
		fmt.Print(cleaned)
	}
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
		fmt.Printf("Error: BIRD command failed: %v\n", err)
		fmt.Println("Make sure BIRD is running in dataplane namespace")
		return nil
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
	}

	return matchingProtocols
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
			allOutput.WriteString(fmt.Sprintf("Error getting advertised routes for %s: %v\n", proto, routeErr))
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
		routeCmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "route", "protocol", proto, "all")
		routeOutput, routeErr := routeCmd.CombinedOutput()

		if routeErr != nil {
			allOutput.WriteString(fmt.Sprintf("Error getting received routes for %s: %v\n", proto, routeErr))
			continue
		}

		cleaned := cleanBIRDOutput(string(routeOutput))
		allOutput.WriteString(fmt.Sprintf("Received routes for %s:\n", proto))
		allOutput.WriteString(cleaned)
	}
	printWithPager(allOutput.String())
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
			allOutput.WriteString(fmt.Sprintf("Error getting rejected routes for %s: %v\n", proto, routeErr))
			continue
		}

		cleaned := cleanBIRDOutput(string(routeOutput))
		allOutput.WriteString(fmt.Sprintf("Rejected routes for %s:\n", proto))
		allOutput.WriteString(cleaned)
	}
	printWithPager(allOutput.String())
}

func showBGPNeighbor(neighborIP string) {
	cmd := exec.Command("pathvector", "status")
	output, err := cmd.CombinedOutput()

	if err != nil && len(output) == 0 {
		fmt.Printf("Error: pathvector command failed: %v\n", err)
		return
	}

	lines := strings.Split(string(output), "\n")
	var matchedPeer string
	var matchedLine string

	for i, line := range lines {
		if i == 0 {
			continue
		}

		if strings.TrimSpace(line) == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) >= 3 {
			if fields[2] == neighborIP {
				matchedPeer = fields[0]
				matchedLine = line
				break
			}
		}
	}

	if matchedPeer == "" {
		fmt.Printf("No BGP neighbor with IP '%s' found\n", neighborIP)
		return
	}

	header := lines[0]
	printWithPager(header + "\n" + matchedLine + "\n")
}

func showBGPNeighborDetail(neighborIP string) {
	cmd := exec.Command("pathvector", "status")
	output, err := cmd.CombinedOutput()

	if err != nil && len(output) == 0 {
		fmt.Printf("Error: pathvector command failed: %v\n", err)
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

func showSystem() {
	fmt.Println()
	fmt.Println("System Information")
	fmt.Println()

	floofVersion := "Unknown"
	osReleaseData, err := os.ReadFile("/etc/os-release")
	if err == nil {
		lines := strings.Split(string(osReleaseData), "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "VERSION=") {
				floofVersion = strings.Trim(strings.TrimPrefix(line, "VERSION="), "\"")
				break
			} else if strings.HasPrefix(line, "PRETTY_NAME=") {
				name := strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				if strings.Contains(name, "FloofOS") {
					floofVersion = name
				}
			}
		}
	}
	if floofVersion == "Unknown" {
		lsbCmd := exec.Command("lsb_release", "-d", "-s")
		if lsbOutput, err := lsbCmd.Output(); err == nil {
			floofVersion = strings.TrimSpace(string(lsbOutput))
		}
	}

	hostname, _ := os.Hostname()

	uptimeData, _ := os.ReadFile("/proc/uptime")
	uptimeStr := "Unknown"
	if len(uptimeData) > 0 {
		parts := strings.Fields(string(uptimeData))
		if len(parts) > 0 {
			uptimeSec, _ := strconv.ParseFloat(parts[0], 64)
			days := int(uptimeSec / 86400)
			hours := int((uptimeSec - float64(days*86400)) / 3600)
			minutes := int((uptimeSec - float64(days*86400) - float64(hours*3600)) / 60)
			uptimeStr = fmt.Sprintf("%d days, %d hours, %d minutes", days, hours, minutes)
		}
	}

	kernelCmd := exec.Command("uname", "-r")
	kernelOutput, _ := kernelCmd.Output()
	kernelVersion := strings.TrimSpace(string(kernelOutput))

	loadData, _ := os.ReadFile("/proc/loadavg")
	loadAvg := "Unknown"
	if len(loadData) > 0 {
		parts := strings.Fields(string(loadData))
		if len(parts) >= 3 {
			loadAvg = fmt.Sprintf("%s, %s, %s (1m, 5m, 15m)", parts[0], parts[1], parts[2])
		}
	}

	vppVersion := "Unknown"
	vppCmd := exec.Command("vppctl", "show", "version")
	if vppOutput, err := vppCmd.CombinedOutput(); err == nil {
		lines := strings.Split(string(vppOutput), "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "vpp ") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					vppVersion = parts[1]
				}
				break
			}
		}
	}

	birdVersion := "Unknown"
	birdCmd := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "status")
	if birdOutput, err := birdCmd.CombinedOutput(); err == nil {
		lines := strings.Split(string(birdOutput), "\n")
		for _, line := range lines {
			if strings.Contains(line, "BIRD") && strings.Contains(line, "ready") {
				parts := strings.Fields(line)
				for i, part := range parts {
					if part == "BIRD" && i+1 < len(parts) {
						birdVersion = fmt.Sprintf("BIRD %s ready", parts[i+1])
						break
					}
				}
				break
			}
		}
	}

	fmt.Printf("FloofOS Version:      %s\n", floofVersion)
	fmt.Printf("Hostname:             %s\n", hostname)
	fmt.Printf("Uptime:               %s\n", uptimeStr)
	fmt.Printf("Kernel:               %s\n", kernelVersion)
	fmt.Printf("Load Average:         %s\n", loadAvg)
	fmt.Printf("VPP:                  %s\n", vppVersion)
	fmt.Printf("BIRD:                 %s\n", birdVersion)
	fmt.Println()
}

func showSystemTime() {
	var out strings.Builder
	out.WriteString("\nSystem Time\n\n")

	if dateOutput, err := exec.Command("date", "+%Y-%m-%d %H:%M:%S %Z").Output(); err == nil {
		out.WriteString(fmt.Sprintf("Current time:  %s", string(dateOutput)))
	}

	timezone := "unknown"
	if tzOutput, err := exec.Command("timedatectl", "show", "-p", "Timezone", "--value").Output(); err == nil && strings.TrimSpace(string(tzOutput)) != "" {
		timezone = strings.TrimSpace(string(tzOutput))
	} else if data, err := os.ReadFile("/etc/timezone"); err == nil {
		timezone = strings.TrimSpace(string(data))
	}
	out.WriteString(fmt.Sprintf("Timezone:      %s\n", timezone))

	service := detectNTPService()
	switch {
	case service == "":
		out.WriteString("NTP service:   not installed\n")
		out.WriteString("NTP sync:      disabled\n")
	case !isServiceActive(service):
		out.WriteString(fmt.Sprintf("NTP service:   %s (inactive)\n", service))
		out.WriteString("NTP sync:      disabled\n")
	default:
		out.WriteString(fmt.Sprintf("NTP service:   %s (active)\n", service))
		if isNTPSynchronized() {
			out.WriteString("NTP sync:      synchronized\n")
		} else {
			out.WriteString("NTP sync:      not synchronized\n")
		}
	}

	if sources, err := exec.Command("chronyc", "sources").Output(); err == nil && strings.TrimSpace(string(sources)) != "" {
		out.WriteString("\nNTP sources:\n")
		out.WriteString(string(sources))
	}

	out.WriteString("\n")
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

func showCommitHistory() {
	fmt.Println("Commit History (last 50 commits):")
	fmt.Println()

	hasCommits := false
	for i := 0; i < maxRollbacks; i++ {
		rollbackPath := fmt.Sprintf("%s/%d", rollbackDir, i)
		if info, err := os.Stat(rollbackPath); err == nil {
			modTime := info.ModTime().Format("2006-01-02 15:04:05")
			current := ""
			if i == 0 {
				current = " (current)"
			}

			comment := ""
			if commentData, err := os.ReadFile(rollbackPath + ".comment"); err == nil && len(commentData) > 0 {
				comment = fmt.Sprintf(" \"%s\"", strings.TrimSpace(string(commentData)))
			}

			fmt.Printf("  %-3d %s%s%s\n", i, modTime, current, comment)
			hasCommits = true
		}
	}

	if !hasCommits {
		fmt.Println("  (no commit history)")
	}
	fmt.Println()
}

func showResource() {
	fmt.Println()
	fmt.Println("System Resources")
	fmt.Println()

	cpuModel := "Unknown"
	cpuCores := "Unknown"
	cpuinfoData, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		lines := strings.Split(string(cpuinfoData), "\n")
		coreCount := 0
		for _, line := range lines {
			if strings.HasPrefix(line, "model name") {
				parts := strings.Split(line, ":")
				if len(parts) > 1 {
					cpuModel = strings.TrimSpace(parts[1])
				}
			}
			if strings.HasPrefix(line, "processor") {
				coreCount++
			}
		}
		if coreCount > 0 {
			cpuCores = fmt.Sprintf("%d", coreCount)
		}
	}

	cpuUsage := "Unknown"
	statData1, _ := os.ReadFile("/proc/stat")
	time.Sleep(100 * time.Millisecond)
	statData2, _ := os.ReadFile("/proc/stat")

	if len(statData1) > 0 && len(statData2) > 0 {
		lines1 := strings.Split(string(statData1), "\n")
		lines2 := strings.Split(string(statData2), "\n")

		if len(lines1) > 0 && len(lines2) > 0 {
			fields1 := strings.Fields(lines1[0])
			fields2 := strings.Fields(lines2[0])

			if len(fields1) >= 8 && len(fields2) >= 8 {
				var idle1, idle2, total1, total2 float64

				for i := 1; i < 8; i++ {
					val1, _ := strconv.ParseFloat(fields1[i], 64)
					val2, _ := strconv.ParseFloat(fields2[i], 64)
					total1 += val1
					total2 += val2
					if i == 4 {
						idle1 = val1
						idle2 = val2
					}
				}

				totalDiff := total2 - total1
				idleDiff := idle2 - idle1

				if totalDiff > 0 {
					usage := (1 - idleDiff/totalDiff) * 100
					cpuUsage = fmt.Sprintf("%.1f%%", usage)
				}
			}
		}
	}

	fmt.Printf("CPU Model:                %s\n", cpuModel)
	fmt.Printf("CPU Cores:                %s\n", cpuCores)
	fmt.Printf("CPU Usage:                %s\n", cpuUsage)

	meminfoData, err := os.ReadFile("/proc/meminfo")
	if err == nil {
		var memTotal, memAvailable, memFree, memUsed int64

		lines := strings.Split(string(meminfoData), "\n")
		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				value, _ := strconv.ParseInt(fields[1], 10, 64)

				switch fields[0] {
				case "MemTotal:":
					memTotal = value / 1024
				case "MemAvailable:":
					memAvailable = value / 1024
				case "MemFree:":
					memFree = value / 1024
				}
			}
		}

		memUsed = memTotal - memAvailable

		hugePagesTotal := 0
		hugePagesUsed := 0
		hugePagesSize := 0

		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				value, _ := strconv.Atoi(fields[1])

				switch fields[0] {
				case "HugePages_Total:":
					hugePagesTotal = value
				case "HugePages_Free:":
					hugeFree := value
					hugePagesUsed = hugePagesTotal - hugeFree
				case "Hugepagesize:":
					hugePagesSize = value / 1024
				}
			}
		}

		fmt.Printf("Total memory:                %dGi\n", memTotal/1024)
		fmt.Printf("Memory used:                 %dGi\n", memUsed/1024)
		fmt.Printf("Memory Free:                 %dGi\n", memFree/1024)
		fmt.Printf("Memory Available:            %dGi\n", memAvailable/1024)

		if hugePagesTotal > 0 {
			hugeTotalMB := hugePagesTotal * hugePagesSize
			hugeUsedMB := hugePagesUsed * hugePagesSize
			hugeFreeMB := hugeTotalMB - hugeUsedMB
			fmt.Printf("HugePages (2MB):      %dMi total, %dMi used, %dMi free\n",
				hugeTotalMB, hugeUsedMB, hugeFreeMB)
		}
	}

	vppMemCmd := exec.Command("vppctl", "show", "memory", "main-heap", "verbose")
	if vppMemOutput, err := vppMemCmd.CombinedOutput(); err == nil {
		output := string(vppMemOutput)
		lines := strings.Split(output, "\n")

		for _, line := range lines {
			if strings.Contains(line, "total:") {
				parts := strings.Fields(line)
				for i, part := range parts {
					if part == "total:" && i+1 < len(parts) {
						fmt.Printf("Memory (main heap):   %s allocated", parts[i+1])

						for j := i; j < len(parts)-1; j++ {
							if parts[j] == "used:" && j+1 < len(parts) {
								fmt.Printf(", %s used\n", parts[j+1])
								break
							}
						}
						break
					}
				}
				break
			}
		}
	}

	vppThreadCmd := exec.Command("vppctl", "show", "threads")
	if vppThreadOutput, err := vppThreadCmd.CombinedOutput(); err == nil {
		output := string(vppThreadOutput)
		lines := strings.Split(output, "\n")

		threadCount := 0
		for _, line := range lines {
			if strings.Contains(line, "vpp_wk_") {
				threadCount++
			}
		}

		if threadCount > 0 {
			fmt.Printf("Worker Threads:       %d\n", threadCount)
		}
	}

	vppIntCmd := exec.Command("vppctl", "show", "interface")
	if vppIntOutput, err := vppIntCmd.CombinedOutput(); err == nil {
		output := string(vppIntOutput)
		lines := strings.Split(output, "\n")

		upCount := 0
		downCount := 0

		for _, line := range lines {
			if strings.Contains(line, " up ") {
				upCount++
			} else if strings.Contains(line, " down ") {
				downCount++
			}
		}

		fmt.Printf("Total Interfaces:     %d (%d up, %d down)\n", upCount+downCount, upCount, downCount)
	}

	dfCmd := exec.Command("df", "-h", "/")
	if dfOutput, err := dfCmd.CombinedOutput(); err == nil {
		lines := strings.Split(string(dfOutput), "\n")
		if len(lines) >= 2 {
			fields := strings.Fields(lines[1])
			if len(fields) >= 5 {
				fmt.Printf("[Disk] Root Filesystem:      %s used / %s total (%s)\n",
					fields[2], fields[1], fields[4])
			}
		}
	}
	fmt.Println()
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
	lines := strings.Split(output, "\n")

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

func shellAccessAllowed() bool {
	return promptUsername() == "root"
}

func executeStartShell() {
	if !shellAccessAllowed() {
		fmt.Println("Error: shell access is restricted to the root user")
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

func executePing(args []string) {
	if len(args) < 2 {
		fmt.Println("Error: Missing destination address")
		fmt.Println("Usage: ping <address> [options]")
		fmt.Println("Type 'ping ?' for help")
		return
	}

	executeVPP(args)
}

func executeTraceroute(args []string) {
	if len(args) < 2 {
		fmt.Println("Error: Missing destination address")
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
		case "source":
			if i+1 < len(args) {
				sourceIP = args[i+1]
				i++
			}
		case "interface":
			if i+1 < len(args) {
				sourceInterface = args[i+1]
				i++
			}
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
	if err != nil {
		fmt.Printf("Error executing traceroute: %v\n", err)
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
		fmt.Println("Usage: delete system <time-zone|logging>")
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
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}
		setLogGlobalEnable()
		fmt.Println("Audit logging reset to default (enabled)")
		auditLogInfo("Reset audit logging to default (enabled)")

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
	os.MkdirAll(configDir, 0755)

	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(usersFile, data, 0600)
}

func getCurrentUserInfo() (*User, error) {
	username := os.Getenv("FLOOFCTL_REAL_USER")

	if username == "" {
		username = loginUsername
	}
	if username == "" {
		username = os.Getenv("SUDO_USER")
	}
	if username == "" {
		username = os.Getenv("USER")
	}
	if username == "" {
		username = os.Getenv("LOGNAME")
	}

	if username == "" {
		uid := syscall.Getuid()
		passwdData, err := os.ReadFile("/etc/passwd")
		if err == nil {
			lines := strings.Split(string(passwdData), "\n")
			for _, line := range lines {
				fields := strings.Split(line, ":")
				if len(fields) >= 3 {
					userUID, _ := strconv.Atoi(fields[2])
					if userUID == uid {
						username = fields[0]
						break
					}
				}
			}
		}
	}

	if username == "" {
		return nil, fmt.Errorf("cannot determine current user")
	}

	if username == "root" {
		return &User{
			Username:  "root",
			Privilege: PrivilegeAdmin,
			Created:   "system",
		}, nil
	}

	db, err := loadUsers()
	if err != nil {
		return nil, err
	}

	for _, user := range db.Users {
		if user.Username == username {
			return &user, nil
		}
	}

	return &User{
		Username:  username,
		Privilege: PrivilegeViewer,
		Created:   "unknown",
	}, nil
}

func requirePrivilege(required UserPrivilege) bool {
	if currentUser == nil {
		return false
	}
	return currentUser.Privilege >= required
}

func setHostname(newHostname string) {
	if newHostname == "" {
		fmt.Println("Error: Hostname cannot be empty")
		return
	}

	for _, c := range newHostname {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_') {
			fmt.Printf("Error: Invalid hostname '%s' (use only alphanumeric, dash, underscore)\n", newHostname)
			return
		}
	}

	fmt.Printf("Setting hostname to '%s'...\n", newHostname)

	cmd := exec.Command("hostnamectl", "set-hostname", newHostname)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if err := os.WriteFile(hostnameFile, []byte(newHostname+"\n"), 0644); err != nil {
			fmt.Printf("Error setting hostname: %v\n", err)
			return
		}

		hostsData, _ := os.ReadFile("/etc/hosts")
		hostsContent := string(hostsData)
		if !strings.Contains(hostsContent, newHostname) {
			hostsLine := fmt.Sprintf("127.0.1.1\t%s\n", newHostname)
			hostsContent = hostsLine + hostsContent
			os.WriteFile("/etc/hosts", []byte(hostsContent), 0644)
		}

		exec.Command("hostname", newHostname).Run()
	} else if len(output) > 0 {
		_ = output
	}

	currentHostname = newHostname

	auditLogConfig(fmt.Sprintf("Set hostname to '%s'", newHostname))
	fmt.Printf("Success: Hostname set to '%s'\n", newHostname)
}

const (
	backupBaseDir = "/etc/floofos-config"
	backupDir     = "/etc/floofos-config/backups"
	rollbackDir   = "/etc/floofos-config/commits"
	maxRollbacks  = 50
)

var configFiles = []string{
	"/etc/pathvector.yml",
	"/etc/vpp/config/head.vpp",
	"/etc/vpp/config/vppcfg.vpp",
	"/etc/vpp/config/tail.vpp",
	"/etc/vpp/dataplane.yaml",
	staticRoutesFile,
	"/etc/floofctl/users.json",
	"/etc/floofctl/log.conf",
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
	loadTailCommands()
}

func loadTailCommands() {
	data, err := os.ReadFile(tailVppFile)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		pendingTailCommands[trimmed] = true
	}
}

func saveTailCommands() error {
	var commands []string
	for cmd := range pendingTailCommands {
		commands = append(commands, cmd)
	}
	content := strings.Join(commands, "\n")
	if len(commands) > 0 {
		content += "\n"
	}
	return os.WriteFile(tailVppFile, []byte(content), 0644)
}

func addTailCommand(cmd string) {
	normalized := strings.TrimSpace(cmd)
	if normalized == "" {
		return
	}
	pendingTailCommands[normalized] = true
	hasUnsavedChanges = true
}

func removeTailCommand(pattern string) bool {
	normalized := strings.TrimSpace(pattern)
	if normalized == "" {
		return false
	}
	found := false
	for cmd := range pendingTailCommands {
		if strings.Contains(cmd, normalized) || cmd == normalized {
			delete(pendingTailCommands, cmd)
			found = true
		}
	}
	if found {
		hasUnsavedChanges = true
	}
	return found
}

func isIpRouteCommand(args []string) bool {
	if len(args) >= 2 && args[0] == "ip" && args[1] == "route" {
		return true
	}
	return false
}

func handleIpRouteCommand(args []string) bool {
	if len(args) < 4 {
		executeVPP(args)
		return true
	}
	action := args[2]
	if applyingCommit && (action == "add" || action == "del") {
		applyStaticRouteStatement(strings.Join(args, " "))
		return true
	}
	if action == "add" {
		fmt.Println("Note: this route stays in the VPP FIB only, the router's own traffic will not use it")
		executeVPP(args)
		routeCmd := strings.Join(args, " ")
		addTailCommand(routeCmd)
		return true
	} else if action == "del" {
		executeVPP(args)
		destParts := args[3:]
		var destPrefix string
		for _, p := range destParts {
			if strings.Contains(p, "/") || strings.Contains(p, ".") || strings.Contains(p, ":") {
				destPrefix = p
				break
			}
		}
		if destPrefix != "" {
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "ip route add") && strings.Contains(cmd, destPrefix) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
		}
		return true
	}
	executeVPP(args)
	return true
}

func isMplsCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "mpls" {
		return true
	}
	if len(args) >= 2 && args[0] == "sr" && args[1] == "mpls" {
		return true
	}
	if len(args) >= 3 && args[0] == "set" && args[1] == "interface" && args[2] == "mpls" {
		return true
	}
	return false
}

func handleMplsCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")
	if args[0] == "mpls" {
		if args[1] == "table" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" && len(args) >= 4 {
				executeVPP(args)
				tableId := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "mpls table add") && strings.Contains(cmd, tableId) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
				return true
			}
		}
		if args[1] == "local-label" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" && len(args) >= 4 {
				executeVPP(args)
				labelValue := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "mpls local-label add") && strings.Contains(cmd, " "+labelValue+" ") {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
				return true
			}
		}
		if args[1] == "tunnel" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
	}
	if args[0] == "sr" && len(args) >= 3 && args[1] == "mpls" {
		if args[2] == "policy" && len(args) >= 4 {
			if args[3] == "add" || args[3] == "te" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[3] == "del" && len(args) >= 6 {
				executeVPP(args)
				var bsidValue string
				for i, a := range args {
					if a == "bsid" && i+1 < len(args) {
						bsidValue = args[i+1]
						break
					}
				}
				if bsidValue != "" {
					for cmd := range pendingTailCommands {
						if (strings.HasPrefix(cmd, "sr mpls policy add") || strings.HasPrefix(cmd, "sr mpls policy te")) && strings.Contains(cmd, "bsid "+bsidValue) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				return true
			} else if args[3] == "mod" {
				executeVPP(args)
				var bsidValue string
				for i, a := range args {
					if a == "bsid" && i+1 < len(args) {
						bsidValue = args[i+1]
						break
					}
				}
				if bsidValue != "" {
					for cmd := range pendingTailCommands {
						if strings.HasPrefix(cmd, "sr mpls policy add") && strings.Contains(cmd, "bsid "+bsidValue) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				addTailCommand(fullCmd)
				return true
			}
		}
		if args[2] == "steer" && len(args) >= 4 {
			if args[3] == "del" && len(args) >= 5 {
				executeVPP(args)
				var prefix string
				for i, a := range args {
					if a == "l3" && i+1 < len(args) {
						prefix = args[i+1]
						break
					}
				}
				if prefix != "" {
					for cmd := range pendingTailCommands {
						if strings.HasPrefix(cmd, "sr mpls steer l3") && strings.Contains(cmd, prefix) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				return true
			} else if args[3] == "l3" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			}
		}
	}
	if args[0] == "set" && len(args) >= 4 && args[1] == "interface" && args[2] == "mpls" {
		executeVPP(args)
		ifaceName := args[3]
		enableDisable := ""
		if len(args) >= 5 {
			enableDisable = args[4]
		}
		if enableDisable == "enable" {
			addTailCommand(fullCmd)
		} else if enableDisable == "disable" {
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "set interface mpls") && strings.Contains(cmd, ifaceName) && strings.Contains(cmd, "enable") {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
		}
		return true
	}
	executeVPP(args)
	return true
}

func isSrv6Command(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "sr" && len(args) >= 2 {
		if args[1] == "localsid" || args[1] == "policy" || args[1] == "steer" || args[1] == "pt" {
			return true
		}
	}
	if args[0] == "set" && len(args) >= 3 && args[1] == "sr" {
		return true
	}
	return false
}

func handleSrv6Command(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")
	if args[0] == "sr" {
		if args[1] == "localsid" {
			if len(args) >= 3 && args[2] == "del" {
				executeVPP(args)
				var localsidAddr string
				for i, a := range args {
					if a == "address" && i+1 < len(args) {
						localsidAddr = args[i+1]
						break
					}
				}
				if localsidAddr != "" {
					for cmd := range pendingTailCommands {
						if strings.HasPrefix(cmd, "sr localsid address") && strings.Contains(cmd, localsidAddr) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				return true
			} else if len(args) >= 3 && args[2] == "address" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			}
		}
		if args[1] == "policy" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" {
				executeVPP(args)
				var bsidValue, indexValue string
				for i, a := range args {
					if a == "bsid" && i+1 < len(args) {
						bsidValue = args[i+1]
					}
					if a == "index" && i+1 < len(args) {
						indexValue = args[i+1]
					}
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "sr policy add") {
						if bsidValue != "" && strings.Contains(cmd, "bsid "+bsidValue) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
						if indexValue != "" && strings.Contains(cmd, "index "+indexValue) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				return true
			} else if args[2] == "mod" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			}
		}
		if args[1] == "steer" && len(args) >= 3 {
			if args[2] == "del" {
				executeVPP(args)
				var prefix, iface string
				for i, a := range args {
					if a == "l3" && i+1 < len(args) {
						prefix = args[i+1]
					}
					if a == "l2" && i+1 < len(args) {
						iface = args[i+1]
					}
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "sr steer l3") && prefix != "" && strings.Contains(cmd, prefix) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
					if strings.HasPrefix(cmd, "sr steer l2") && iface != "" && strings.Contains(cmd, iface) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
				return true
			} else if args[2] == "l3" || args[2] == "l2" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			}
		}
		if args[1] == "pt" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" && len(args) >= 5 {
				executeVPP(args)
				var ifaceName string
				for i, a := range args {
					if a == "iface" && i+1 < len(args) {
						ifaceName = args[i+1]
						break
					}
				}
				if ifaceName != "" {
					for cmd := range pendingTailCommands {
						if strings.HasPrefix(cmd, "sr pt add") && strings.Contains(cmd, ifaceName) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				return true
			}
		}
	}
	if args[0] == "set" && len(args) >= 3 && args[1] == "sr" {
		executeVPP(args)
		addTailCommand(fullCmd)
		return true
	}
	executeVPP(args)
	return true
}

func isWireguardCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "wireguard" {
		return true
	}
	if args[0] == "set" && len(args) >= 3 && args[1] == "wireguard" {
		return true
	}
	return false
}

func handleWireguardCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")
	if args[0] == "wireguard" {
		if args[1] == "create" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		} else if args[1] == "delete" && len(args) >= 3 {
			executeVPP(args)
			ifaceName := args[2]
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "wireguard create") && strings.Contains(cmd, ifaceName) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
			return true
		} else if args[1] == "peer" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "remove" && len(args) >= 4 {
				executeVPP(args)
				peerIndex := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "wireguard peer add") {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
						_ = peerIndex
					}
				}
				return true
			}
		}
	}
	if args[0] == "set" && len(args) >= 3 && args[1] == "wireguard" {
		executeVPP(args)
		addTailCommand(fullCmd)
		return true
	}
	executeVPP(args)
	return true
}

func isGreCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "create" && len(args) >= 2 && args[1] == "gre" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "gre" {
		return true
	}
	return false
}

func isIpsecCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "ipsec" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "ipsec" {
		return true
	}
	if args[0] == "clear" && len(args) >= 2 && args[1] == "ipsec" {
		return true
	}
	if args[0] == "set" && len(args) >= 2 {
		if args[1] == "ipsec" {
			return true
		}
		if len(args) >= 3 && args[1] == "interface" && args[2] == "ipsec" {
			return true
		}
	}
	return false
}

func isIpipCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "create" && len(args) >= 2 {
		if args[1] == "ipip" || args[1] == "6rd" {
			return true
		}
	}
	if args[0] == "delete" && len(args) >= 2 {
		if args[1] == "ipip" || args[1] == "6rd" {
			return true
		}
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "ipip" {
		return true
	}
	return false
}

func isIkev2Command(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "ikev2" {
		return true
	}
	if args[0] == "set" && len(args) >= 2 && args[1] == "ikev2" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "ikev2" {
		return true
	}
	return false
}

func isL3xcCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "l3xc" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "l3xc" {
		return true
	}
	return false
}

func handleL3xcCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "l3xc" {
		if len(args) >= 2 && args[1] == "add" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		} else if len(args) >= 2 && args[1] == "del" {
			executeVPP(args)
			var ifaceName string
			if len(args) >= 3 {
				ifaceName = args[2]
			}
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "l3xc add") && strings.Contains(cmd, ifaceName) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
			return true
		}
	}

	if args[0] == "show" && args[1] == "l3xc" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func isL2Command(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "bvi" {
		return true
	}
	if args[0] == "l2fib" {
		return true
	}
	if args[0] == "l2" && len(args) >= 2 && args[1] == "rewrite" {
		return true
	}
	if args[0] == "set" && len(args) >= 3 {
		if args[1] == "interface" && args[2] == "l2" {
			return true
		}
		if args[1] == "bridge-domain" {
			if len(args) >= 4 && args[3] == "arp" {
				return true
			}
		}
		if args[1] == "l2fib" {
			return true
		}
	}
	if args[0] == "clear" && len(args) >= 2 && args[1] == "l2fib" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 {
		if args[1] == "l2fib" || args[1] == "l2patch" || args[1] == "l2xcrw" || args[1] == "mode" {
			return true
		}
		if args[1] == "l2" && len(args) >= 3 && args[2] == "rewrite" {
			return true
		}
	}
	return false
}

func isQosCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "qos" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "qos" {
		return true
	}
	return false
}

func handleQosCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "qos" {
		if args[1] == "egress" && len(args) >= 3 && args[2] == "map" {
			hasDelete := false
			for _, arg := range args {
				if arg == "delete" {
					hasDelete = true
					break
				}
			}
			executeVPP(args)
			if hasDelete {
				var mapId string
				for i, arg := range args {
					if arg == "id" && i+1 < len(args) {
						mapId = args[i+1]
						break
					}
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "qos egress map") && strings.Contains(cmd, "id "+mapId) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}

		if args[1] == "mark" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}

		if args[1] == "record" {
			hasDisable := false
			for _, arg := range args {
				if arg == "disable" {
					hasDisable = true
					break
				}
			}
			executeVPP(args)
			if hasDisable {
				var ifaceName string
				if len(args) >= 4 {
					ifaceName = args[3]
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "qos record") && strings.Contains(cmd, ifaceName) && !strings.Contains(cmd, "disable") {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}

		if args[1] == "store" {
			hasDisable := false
			for _, arg := range args {
				if arg == "disable" {
					hasDisable = true
					break
				}
			}
			executeVPP(args)
			if hasDisable {
				var ifaceName string
				if len(args) >= 4 {
					ifaceName = args[3]
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "qos store") && strings.Contains(cmd, ifaceName) && !strings.Contains(cmd, "disable") {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}
	}

	if args[0] == "show" && args[1] == "qos" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func isPolicerCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "policer" {
		return true
	}
	if args[0] == "configure" && len(args) >= 2 && args[1] == "policer" {
		return true
	}
	if args[0] == "show" && len(args) >= 2 && args[1] == "policer" {
		return true
	}
	return false
}

func handlePolicerCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "policer" {
		if args[1] == "add" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}

		if args[1] == "del" {
			executeVPP(args)
			var policerName, policerIndex string
			for i, arg := range args {
				if arg == "name" && i+1 < len(args) {
					policerName = args[i+1]
				}
				if arg == "index" && i+1 < len(args) {
					policerIndex = args[i+1]
				}
			}
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "policer add") {
					if policerName != "" && strings.Contains(cmd, "name "+policerName) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
				if strings.HasPrefix(cmd, "configure policer") || strings.HasPrefix(cmd, "policer bind") ||
					strings.HasPrefix(cmd, "policer input") || strings.HasPrefix(cmd, "policer output") {
					if policerName != "" && strings.Contains(cmd, policerName) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
					if policerIndex != "" && strings.Contains(cmd, "index "+policerIndex) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			}
			return true
		}

		if args[1] == "bind" {
			hasUnbind := false
			for _, arg := range args {
				if arg == "unbind" {
					hasUnbind = true
					break
				}
			}
			executeVPP(args)
			if hasUnbind {
				var policerName string
				for i, arg := range args {
					if arg == "name" && i+1 < len(args) {
						policerName = args[i+1]
						break
					}
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "policer bind") && strings.Contains(cmd, policerName) && !strings.Contains(cmd, "unbind") {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}

		if args[1] == "input" {
			hasUnapply := false
			for _, arg := range args {
				if arg == "unapply" {
					hasUnapply = true
					break
				}
			}
			executeVPP(args)
			if hasUnapply {
				var policerName, ifaceName string
				for i, arg := range args {
					if arg == "name" && i+1 < len(args) {
						policerName = args[i+1]
					}
				}
				if len(args) >= 3 {
					ifaceName = args[len(args)-1]
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "policer input") && !strings.Contains(cmd, "unapply") {
						if (policerName != "" && strings.Contains(cmd, policerName)) || strings.Contains(cmd, ifaceName) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}

		if args[1] == "output" {
			hasUnapply := false
			for _, arg := range args {
				if arg == "unapply" {
					hasUnapply = true
					break
				}
			}
			executeVPP(args)
			if hasUnapply {
				var policerName, ifaceName string
				for i, arg := range args {
					if arg == "name" && i+1 < len(args) {
						policerName = args[i+1]
					}
				}
				if len(args) >= 3 {
					ifaceName = args[len(args)-1]
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "policer output") && !strings.Contains(cmd, "unapply") {
						if (policerName != "" && strings.Contains(cmd, policerName)) || strings.Contains(cmd, ifaceName) {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}

		if args[1] == "reset" {
			executeVPP(args)
			return true
		}
	}

	if args[0] == "configure" && args[1] == "policer" {
		executeVPP(args)
		addTailCommand(fullCmd)
		return true
	}

	if args[0] == "show" && args[1] == "policer" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func handleL2Command(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "bvi" {
		if args[1] == "create" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		} else if args[1] == "delete" && len(args) >= 3 {
			executeVPP(args)
			ifaceName := args[2]
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "bvi create") {
					if strings.Contains(cmd, "instance") {
						parts := strings.Fields(cmd)
						for i, p := range parts {
							if p == "instance" && i+1 < len(parts) {
								if strings.Contains(ifaceName, parts[i+1]) {
									delete(pendingTailCommands, cmd)
									hasUnsavedChanges = true
								}
							}
						}
					}
				}
			}
			return true
		}
	}

	if args[0] == "l2fib" {
		if args[1] == "add" {
			executeVPP(args)
			hasStatic := false
			for _, arg := range args {
				if arg == "static" {
					hasStatic = true
					break
				}
			}
			if hasStatic {
				addTailCommand(fullCmd)
			}
			return true
		} else if args[1] == "del" && len(args) >= 4 {
			executeVPP(args)
			mac := args[2]
			bdId := args[3]
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "l2fib add") && strings.Contains(cmd, mac) && strings.Contains(cmd, bdId) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
			return true
		}
	}

	if args[0] == "l2" && args[1] == "rewrite" && len(args) >= 3 && args[2] == "entry" {
		hasDel := false
		for _, arg := range args {
			if arg == "del" {
				hasDel = true
				break
			}
		}
		executeVPP(args)
		if hasDel {
			var index string
			for i, arg := range args {
				if arg == "index" && i+1 < len(args) {
					index = args[i+1]
					break
				}
			}
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "l2 rewrite entry") && strings.Contains(cmd, "index "+index) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
		} else {
			addTailCommand(fullCmd)
		}
		return true
	}

	if args[0] == "set" && args[1] == "interface" && args[2] == "l2" {
		if len(args) >= 4 && args[3] == "xconnect" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
		if len(args) >= 4 && args[3] == "xcrw" {
			hasDel := false
			for _, arg := range args {
				if arg == "del" {
					hasDel = true
					break
				}
			}
			executeVPP(args)
			if hasDel {
				var ifaceName string
				if len(args) >= 5 {
					ifaceName = args[4]
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "set interface l2 xcrw") && strings.Contains(cmd, ifaceName) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}
		if len(args) >= 4 && args[3] == "rewrite" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
		if len(args) >= 4 && args[3] == "tag-rewrite" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
		if len(args) >= 4 && args[3] == "pbb-tag-rewrite" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
	}

	if args[0] == "set" && args[1] == "bridge-domain" && len(args) >= 4 && args[3] == "arp" {
		if len(args) >= 5 && args[4] == "entry" {
			hasDel := false
			hasDelAll := false
			for _, arg := range args {
				if arg == "del" {
					hasDel = true
				}
				if arg == "del-all" {
					hasDelAll = true
				}
			}
			executeVPP(args)
			if hasDelAll {
				bdId := args[2]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "set bridge-domain arp entry") && strings.Contains(cmd, bdId) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else if hasDel {
				bdId := args[2]
				var ipAddr string
				if len(args) >= 6 {
					ipAddr = args[5]
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "set bridge-domain arp entry") && strings.Contains(cmd, bdId) && strings.Contains(cmd, ipAddr) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}
	}

	if args[0] == "set" && args[1] == "l2fib" && len(args) >= 3 && args[2] == "scan-delay" {
		executeVPP(args)
		for cmd := range pendingTailCommands {
			if strings.HasPrefix(cmd, "set l2fib scan-delay") {
				delete(pendingTailCommands, cmd)
			}
		}
		addTailCommand(fullCmd)
		return true
	}

	if args[0] == "clear" && args[1] == "l2fib" {
		executeVPP(args)
		return true
	}

	if args[0] == "show" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func handleIkev2Command(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "ikev2" {
		if args[1] == "profile" && len(args) >= 3 {
			if args[2] == "add" && len(args) >= 4 {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" && len(args) >= 4 {
				executeVPP(args)
				profileId := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ikev2 profile") && strings.Contains(cmd, profileId) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
				return true
			} else if args[2] == "set" && len(args) >= 4 {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			}
		}

		if args[1] == "set" && len(args) >= 3 {
			if args[2] == "liveness" {
				executeVPP(args)
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ikev2 set liveness") {
						delete(pendingTailCommands, cmd)
					}
				}
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "logging" && len(args) >= 4 && args[3] == "level" {
				executeVPP(args)
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ikev2 set logging level") {
						delete(pendingTailCommands, cmd)
					}
				}
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "sleep" && len(args) >= 4 && args[3] == "interval" {
				executeVPP(args)
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ikev2 set sleep interval") {
						delete(pendingTailCommands, cmd)
					}
				}
				addTailCommand(fullCmd)
				return true
			}
		}

		if args[1] == "dpd" && len(args) >= 3 && args[2] == "disable" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}

		if args[1] == "initiate" {
			executeVPP(args)
			return true
		}
	}

	if args[0] == "set" && args[1] == "ikev2" && len(args) >= 4 && args[2] == "local" && args[3] == "key" {
		executeVPP(args)
		for cmd := range pendingTailCommands {
			if strings.HasPrefix(cmd, "set ikev2 local key") {
				delete(pendingTailCommands, cmd)
			}
		}
		addTailCommand(fullCmd)
		return true
	}

	if args[0] == "show" && args[1] == "ikev2" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func handleIpipCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "create" && args[1] == "ipip" && len(args) >= 3 && args[2] == "tunnel" {
		executeVPP(args)
		addTailCommand(fullCmd)
		return true
	}

	if args[0] == "create" && args[1] == "6rd" && len(args) >= 3 && args[2] == "tunnel" {
		executeVPP(args)
		addTailCommand(fullCmd)
		return true
	}

	if args[0] == "delete" && args[1] == "ipip" && len(args) >= 3 && args[2] == "tunnel" {
		executeVPP(args)
		var swIfIndex string
		for i, arg := range args {
			if arg == "sw_if_index" && i+1 < len(args) {
				swIfIndex = args[i+1]
				break
			}
		}
		for cmd := range pendingTailCommands {
			if strings.HasPrefix(cmd, "create ipip tunnel") {
				if swIfIndex != "" && strings.Contains(cmd, swIfIndex) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
		}
		return true
	}

	if args[0] == "delete" && args[1] == "6rd" && len(args) >= 3 && args[2] == "tunnel" {
		executeVPP(args)
		var swIfIndex string
		for i, arg := range args {
			if arg == "sw_if_index" && i+1 < len(args) {
				swIfIndex = args[i+1]
				break
			}
		}
		for cmd := range pendingTailCommands {
			if strings.HasPrefix(cmd, "create 6rd tunnel") {
				if swIfIndex != "" && strings.Contains(cmd, swIfIndex) {
					delete(pendingTailCommands, cmd)
					hasUnsavedChanges = true
				}
			}
		}
		return true
	}

	if args[0] == "show" && args[1] == "ipip" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func handleIpsecCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")

	if args[0] == "ipsec" {
		if args[1] == "itf" && len(args) >= 3 {
			if args[2] == "create" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "delete" && len(args) >= 4 {
				executeVPP(args)
				ifaceName := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ipsec itf create") {
						if strings.Contains(cmd, "instance") {
							parts := strings.Fields(cmd)
							for i, p := range parts {
								if p == "instance" && i+1 < len(parts) {
									if strings.Contains(ifaceName, parts[i+1]) {
										delete(pendingTailCommands, cmd)
										hasUnsavedChanges = true
									}
								}
							}
						}
					}
				}
				return true
			}
		}

		if args[1] == "sa" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" {
				executeVPP(args)
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ipsec sa add") {
						for i, arg := range args {
							if i >= 3 {
								if strings.Contains(cmd, arg) {
									delete(pendingTailCommands, cmd)
									hasUnsavedChanges = true
									break
								}
							}
						}
					}
				}
				return true
			} else if args[2] == "bind" || args[2] == "unbind" {
				executeVPP(args)
				if args[2] == "bind" {
					addTailCommand(fullCmd)
				} else {
					for cmd := range pendingTailCommands {
						if strings.HasPrefix(cmd, "ipsec sa bind") {
							if len(args) >= 4 && strings.Contains(cmd, args[3]) {
								delete(pendingTailCommands, cmd)
								hasUnsavedChanges = true
							}
						}
					}
				}
				return true
			}
		}

		if args[1] == "spd" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" && len(args) >= 4 {
				executeVPP(args)
				spdId := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ipsec spd add") && strings.Contains(cmd, spdId) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
				return true
			}
		}

		if args[1] == "policy" && len(args) >= 3 {
			if args[2] == "add" {
				executeVPP(args)
				addTailCommand(fullCmd)
				return true
			} else if args[2] == "del" {
				executeVPP(args)
				var spdId, priority string
				for i, arg := range args {
					if arg == "spd" && i+1 < len(args) {
						spdId = args[i+1]
					}
					if arg == "priority" && i+1 < len(args) {
						priority = args[i+1]
					}
				}
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ipsec policy add") {
						matchSpd := spdId == "" || strings.Contains(cmd, "spd "+spdId)
						matchPri := priority == "" || strings.Contains(cmd, "priority "+priority)
						if matchSpd && matchPri {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
				return true
			}
		}

		if args[1] == "tunnel" && len(args) >= 3 && args[2] == "protect" {
			hasAdd := false
			hasDel := false
			for _, arg := range args {
				if arg == "add" {
					hasAdd = true
				}
				if arg == "del" {
					hasDel = true
				}
			}
			executeVPP(args)
			if hasAdd {
				addTailCommand(fullCmd)
			} else if hasDel && len(args) >= 4 {
				ifaceName := args[3]
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "ipsec tunnel protect") && strings.Contains(cmd, ifaceName) {
						delete(pendingTailCommands, cmd)
						hasUnsavedChanges = true
					}
				}
			}
			return true
		}

		if args[1] == "select" && len(args) >= 3 && args[2] == "backend" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
	}

	if args[0] == "set" {
		if args[1] == "interface" && len(args) >= 4 && args[2] == "ipsec" && args[3] == "spd" {
			executeVPP(args)
			addTailCommand(fullCmd)
			return true
		}
		if args[1] == "ipsec" && len(args) >= 4 && args[2] == "async" && args[3] == "mode" {
			executeVPP(args)
			for cmd := range pendingTailCommands {
				if strings.HasPrefix(cmd, "set ipsec async mode") {
					delete(pendingTailCommands, cmd)
				}
			}
			addTailCommand(fullCmd)
			return true
		}
	}

	if args[0] == "show" && args[1] == "ipsec" {
		executeVPP(args)
		return true
	}

	if args[0] == "clear" && args[1] == "ipsec" {
		executeVPP(args)
		return true
	}

	executeVPP(args)
	return true
}

func handleGreCommand(args []string) bool {
	if len(args) < 2 {
		executeVPP(args)
		return true
	}
	fullCmd := strings.Join(args, " ")
	if args[0] == "create" && args[1] == "gre" {
		if len(args) >= 3 && args[2] == "tunnel" {
			hasDel := false
			for _, arg := range args {
				if arg == "del" {
					hasDel = true
					break
				}
			}
			executeVPP(args)
			if hasDel {
				for cmd := range pendingTailCommands {
					if strings.HasPrefix(cmd, "create gre tunnel") {
						srcMatch := false
						dstMatch := false
						for i, arg := range args {
							if arg == "src" && i+1 < len(args) {
								if strings.Contains(cmd, "src "+args[i+1]) {
									srcMatch = true
								}
							}
							if arg == "dst" && i+1 < len(args) {
								if strings.Contains(cmd, "dst "+args[i+1]) {
									dstMatch = true
								}
							}
						}
						if srcMatch && dstMatch {
							delete(pendingTailCommands, cmd)
							hasUnsavedChanges = true
						}
					}
				}
			} else {
				addTailCommand(fullCmd)
			}
			return true
		}
	}
	if args[0] == "show" && args[1] == "gre" {
		executeVPP(args)
		return true
	}
	executeVPP(args)
	return true
}

func createWireguardKeypair(name string) {
	os.MkdirAll(wireguardKeyDir, 0700)
	if name == "" {
		for i := 1; ; i++ {
			candidateName := fmt.Sprintf("wg-key-%d", i)
			privateFile := filepath.Join(wireguardKeyDir, candidateName+".private")
			if _, err := os.Stat(privateFile); os.IsNotExist(err) {
				name = candidateName
				break
			}
		}
	}
	privateFile := filepath.Join(wireguardKeyDir, name+".private")
	publicFile := filepath.Join(wireguardKeyDir, name+".public")
	if _, err := os.Stat(privateFile); err == nil {
		fmt.Printf("Error: Keypair '%s' already exists\n", name)
		return
	}
	genKeyCmd := exec.Command("wg", "genkey")
	privateKey, err := genKeyCmd.Output()
	if err != nil {
		fmt.Printf("Error generating private key: %v\n", err)
		fmt.Println("Make sure wireguard-tools is installed")
		return
	}
	privateKeyStr := strings.TrimSpace(string(privateKey))
	pubKeyCmd := exec.Command("wg", "pubkey")
	pubKeyCmd.Stdin = strings.NewReader(privateKeyStr)
	publicKey, err := pubKeyCmd.Output()
	if err != nil {
		fmt.Printf("Error generating public key: %v\n", err)
		return
	}
	publicKeyStr := strings.TrimSpace(string(publicKey))
	if err := os.WriteFile(privateFile, []byte(privateKeyStr+"\n"), 0600); err != nil {
		fmt.Printf("Error saving private key: %v\n", err)
		return
	}
	if err := os.WriteFile(publicFile, []byte(publicKeyStr+"\n"), 0644); err != nil {
		fmt.Printf("Error saving public key: %v\n", err)
		return
	}
	fmt.Printf("WireGuard keypair '%s' generated successfully\n", name)
	fmt.Printf("  Private key: %s\n", privateKeyStr)
	fmt.Printf("  Public key:  %s\n", publicKeyStr)
	fmt.Println()
	fmt.Printf("Keys saved to:\n")
	fmt.Printf("  %s\n", privateFile)
	fmt.Printf("  %s\n", publicFile)
	hasUnsavedChanges = true
}

func showWireguardKeypairs() {
	entries, err := os.ReadDir(wireguardKeyDir)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("No WireGuard keypairs found")
			return
		}
		fmt.Printf("Error reading keypairs: %v\n", err)
		return
	}
	keypairs := make(map[string]bool)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".private") {
			name := strings.TrimSuffix(entry.Name(), ".private")
			keypairs[name] = true
		}
	}
	if len(keypairs) == 0 {
		fmt.Println("No WireGuard keypairs found")
		return
	}
	fmt.Println("WireGuard Keypairs:")
	fmt.Println("-------------------")
	for name := range keypairs {
		privateFile := filepath.Join(wireguardKeyDir, name+".private")
		publicFile := filepath.Join(wireguardKeyDir, name+".public")
		privateKey := ""
		publicKey := ""
		if data, err := os.ReadFile(privateFile); err == nil {
			privateKey = strings.TrimSpace(string(data))
		}
		if data, err := os.ReadFile(publicFile); err == nil {
			publicKey = strings.TrimSpace(string(data))
		}
		fmt.Printf("\nName: %s\n", name)
		fmt.Printf("  Private key: %s\n", privateKey)
		fmt.Printf("  Public key:  %s\n", publicKey)
	}
	fmt.Println()
}

func showWireguardKeypair(name string) {
	privateFile := filepath.Join(wireguardKeyDir, name+".private")
	publicFile := filepath.Join(wireguardKeyDir, name+".public")
	if _, err := os.Stat(privateFile); os.IsNotExist(err) {
		fmt.Printf("Error: Keypair '%s' not found\n", name)
		return
	}
	privateKey := ""
	publicKey := ""
	if data, err := os.ReadFile(privateFile); err == nil {
		privateKey = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile(publicFile); err == nil {
		publicKey = strings.TrimSpace(string(data))
	}
	fmt.Printf("WireGuard Keypair: %s\n", name)
	fmt.Printf("  Private key: %s\n", privateKey)
	fmt.Printf("  Public key:  %s\n", publicKey)
}

func deleteWireguardKeypair(name string) {
	privateFile := filepath.Join(wireguardKeyDir, name+".private")
	publicFile := filepath.Join(wireguardKeyDir, name+".public")
	if _, err := os.Stat(privateFile); os.IsNotExist(err) {
		fmt.Printf("Error: Keypair '%s' not found\n", name)
		return
	}
	os.Remove(privateFile)
	os.Remove(publicFile)
	fmt.Printf("WireGuard keypair '%s' deleted\n", name)
	hasUnsavedChanges = true
}

func createAutoBackup(comment string) {
	initBackupSystem()

	for i := maxRollbacks - 2; i >= 0; i-- {
		oldPath := fmt.Sprintf("%s/%d", rollbackDir, i)
		newPath := fmt.Sprintf("%s/%d", rollbackDir, i+1)

		os.RemoveAll(newPath)

		if _, err := os.Stat(oldPath); err == nil {
			os.Rename(oldPath, newPath)
			os.Rename(oldPath+".comment", newPath+".comment")
		}
	}

	rollback0 := fmt.Sprintf("%s/0", rollbackDir)
	os.MkdirAll(rollback0, 0755)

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
}

func backupExport(name string, exportPath string) {
	initBackupSystem()

	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		fmt.Println("Error: Invalid backup name")
		return
	}

	os.MkdirAll(exportPath, 0755)

	tarFile := fmt.Sprintf("%s/%s.tar.gz", exportPath, name)

	if _, err := os.Stat(tarFile); err == nil {
		fmt.Printf("Error: Backup '%s' already exists at %s\n", name, tarFile)
		return
	}

	tempDir := fmt.Sprintf("/tmp/floofos-backup-%s", name)
	os.RemoveAll(tempDir)
	os.MkdirAll(tempDir, 0755)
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
		fmt.Println("Error: No config files found to backup")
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
		fmt.Printf("Error: Backup '%s' not found\n", tarFile)
		fmt.Println("Use 'show backups' to list available backups")
		return
	}

	tempDir := fmt.Sprintf("/tmp/floofos-restore-%d", time.Now().Unix())
	os.MkdirAll(tempDir, 0755)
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
			fmt.Printf("Warning: Failed to restore %s: %v\n", file, err)
			continue
		}
		restoredCount++
	}

	if restoredCount == 0 {
		fmt.Println("Error: No files were restored from backup")
		return
	}

	hasUnsavedChanges = true
	auditLogInfo(fmt.Sprintf("Backup imported: %s (%d files)", name, restoredCount))
	fmt.Printf("Configuration imported from: %s\n", tarFile)
	fmt.Printf("Files restored: %d\n", restoredCount)
	fmt.Println()
	fmt.Println("Run 'commit' to apply changes")
	fmt.Println("Reboot required after commit: run 'system reboot'")
}

func restoreRollback(num int) {
	rollbackPath := fmt.Sprintf("%s/%d", rollbackDir, num)

	if _, err := os.Stat(rollbackPath); err != nil {
		fmt.Printf("Error: Rollback %d not found\n", num)
		fmt.Println("Type 'rollback ?' for available rollback points")
		return
	}

	if !restoreConfigFiles(rollbackPath) {
		fmt.Println("Rollback failed")
		return
	}

	staticRoutesChanged = true
	resetHelpCache()
	if configSession.Open() {
		configSession.Committed(renderRunningConfig())
	}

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
				if file == staticRoutesFile {
					os.Remove(file)
				}
				continue
			}
			fmt.Printf("Error: Failed to read %s\n", filename)
			return false
		}

		dir := filepath.Dir(file)
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Printf("Error: Failed to create directory for %s\n", filename)
			return false
		}

		err = os.WriteFile(file, data, 0644)
		if err != nil {
			fmt.Printf("Error: Failed to write %s\n", filename)
			return false
		}
	}
	return true
}

func isLoggingGlobalEnabled() bool {
	data, err := os.ReadFile(logConfFile)
	if err != nil {
		return true
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "LOGGING_GLOBAL_ENABLED=") {
			value := strings.TrimPrefix(line, "LOGGING_GLOBAL_ENABLED=")
			return value == "true"
		}
	}
	return true
}

func isLoggingSystemEnabled() bool {
	if !isLoggingGlobalEnabled() {
		return false
	}

	data, err := os.ReadFile(logConfFile)
	if err != nil {
		return true
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "LOGGING_SYSTEM_ENABLED=") {
			value := strings.TrimPrefix(line, "LOGGING_SYSTEM_ENABLED=")
			return value == "true"
		}
	}
	return true
}

func isLoggingBGPEnabled() bool {
	if !isLoggingGlobalEnabled() {
		return false
	}

	data, err := os.ReadFile(logConfFile)
	if err != nil {
		return true
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "LOGGING_BGP_ENABLED=") {
			value := strings.TrimPrefix(line, "LOGGING_BGP_ENABLED=")
			return value == "true"
		}
	}
	return true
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

func setLogGlobalEnable() {
	cmd := exec.Command("systemctl", "start", "rsyslog")
	cmd.Run()
	cmd = exec.Command("systemctl", "enable", "rsyslog")
	cmd.Run()

	if err := setLogConfig("LOGGING_GLOBAL_ENABLED", true); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	if err := setLogConfig("LOGGING_SYSTEM_ENABLED", true); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	if err := setLogConfig("LOGGING_BGP_ENABLED", true); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	applyBGPSyslogRule(true)

	fmt.Println("All logging systems enabled")
}

func setLogGlobalDisable() {
	fmt.Println("WARNING: This will disable ALL logging systems")
	fmt.Println("  - System audit logs will stop")
	fmt.Println("  - BGP routing logs will stop")
	fmt.Println("  - Critical events will not be recorded")
	fmt.Println()
	fmt.Println("To proceed, run: set all logging disable confirm")
}

func setLogGlobalDisableConfirmed() {

	cmd := exec.Command("systemctl", "stop", "rsyslog")
	cmd.Run()
	cmd = exec.Command("systemctl", "disable", "rsyslog")
	cmd.Run()

	if err := setLogConfig("LOGGING_GLOBAL_ENABLED", false); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	if err := setLogConfig("LOGGING_SYSTEM_ENABLED", false); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	if err := setLogConfig("LOGGING_BGP_ENABLED", false); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}

	fmt.Println("All logging systems disabled")
}

func setLogSystemEnable() {
	if err := setLogConfig("LOGGING_SYSTEM_ENABLED", true); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	fmt.Println("Audit logging enabled")
}

func setLogSystemDisable() {
	if err := setLogConfig("LOGGING_SYSTEM_ENABLED", false); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	fmt.Println("Audit logging disabled")
}

func applyBGPSyslogRule(enabled bool) {
	if _, err := os.Stat(filepath.Dir(bgpSyslogRule)); err != nil {
		return
	}

	if enabled {
		if _, err := os.Stat(bgpSyslogRule); err != nil {
			return
		}
		os.Remove(bgpSyslogRule)
	} else {
		rule := ":programname, startswith, \"bird\" stop\n"
		if err := os.WriteFile(bgpSyslogRule, []byte(rule), 0644); err != nil {
			fmt.Printf("Warning: Failed to update rsyslog rule: %v\n", err)
			return
		}
	}

	if err := exec.Command("systemctl", "restart", "rsyslog").Run(); err != nil {
		fmt.Println("Warning: Failed to reload rsyslog, the change applies on next restart")
	}
}

func setLogBGPEnable() {
	if err := setLogConfig("LOGGING_BGP_ENABLED", true); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	applyBGPSyslogRule(true)
	fmt.Println("BGP logging enabled")
}

func setLogBGPDisable() {
	if err := setLogConfig("LOGGING_BGP_ENABLED", false); err != nil {
		fmt.Println("Error: Failed to update configuration")
		return
	}
	applyBGPSyslogRule(false)
	fmt.Println("BGP logging disabled")
	fmt.Println("BIRD messages are no longer written to syslog")
}

func listNamedBackups() {
	fmt.Println("Available backups:")

	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) == 0 {
		fmt.Println("  (no backups)")
		return
	}

	found := false
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".tar.gz") {
			info, _ := entry.Info()
			modTime := info.ModTime().Format("2006-01-02 15:04:05")
			name := strings.TrimSuffix(entry.Name(), ".tar.gz")
			size := info.Size() / 1024
			fmt.Printf("  %-25s %s  %dKB\n", name, modTime, size)
			found = true
		}
	}
	if !found {
		fmt.Println("  (no backups)")
	}
	fmt.Println()
}

func showAllBackups() {
	fmt.Println("Exported Backups:")
	fmt.Printf("  Location: %s\n", backupDir)
	fmt.Println()

	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) == 0 {
		fmt.Println("  (no backups)")
	} else {
		found := false
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".tar.gz") {
				info, _ := entry.Info()
				modTime := info.ModTime().Format("2006-01-02 15:04:05")
				name := strings.TrimSuffix(entry.Name(), ".tar.gz")
				size := info.Size() / 1024
				fmt.Printf("  %-25s %s  %dKB\n", name, modTime, size)
				found = true
			}
		}
		if !found {
			fmt.Println("  (no backups)")
		}
	}

	fmt.Println()
	fmt.Println("Rollback History (last 50 commits):")

	hasRollbacks := false
	for i := 0; i < maxRollbacks; i++ {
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
	}

	fmt.Println()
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
			fmt.Printf("  ... and %d more (use 'show backups' to see all)\n", count-10)
		}
	}

	fmt.Println()
}

func getFilename(path string) string {
	parts := strings.Split(path, "/")
	return parts[len(parts)-1]
}

func showTrafficInterface(ifname string) {
	testCmd := exec.Command("vppctl", "show", "interface", ifname)
	testOutput, err := testCmd.CombinedOutput()

	validInterface := false
	if err == nil && len(testOutput) > 0 {
		outputStr := string(testOutput)
		if strings.Contains(outputStr, "unknown input") {
			validInterface = false
		} else if strings.Contains(outputStr, "rx packets") || strings.Contains(outputStr, "tx packets") {
			validInterface = true
		}
	}

	if !validInterface {
		fmt.Printf("Error: Interface '%s' not found\n", ifname)
		fmt.Println()
		fmt.Println("Available interfaces:")
		listCmd := exec.Command("vppctl", "show", "interface")
		if output, err := listCmd.CombinedOutput(); err == nil {
			lines := strings.Split(string(output), "\n")
			foundAny := false
			for _, line := range lines {
				if strings.Contains(line, " up ") || strings.Contains(line, " down ") {
					fields := strings.Fields(line)
					if len(fields) > 0 {
						fmt.Printf("  %s\n", fields[0])
						foundAny = true
					}
				}
			}
			if !foundAny {
				fmt.Println("  (no interfaces found)")
			}
		} else {
			fmt.Println("  (unable to list interfaces)")
		}
		fmt.Println()
		return
	}

	if err := ui.Init(); err != nil {
		fmt.Printf("Error: Failed to initialize UI: %v\n", err)
		return
	}
	defer ui.Close()

	rxChart := widgets.NewPlot()
	rxChart.Title = fmt.Sprintf("Interface %s - Receive Traffic (Kbps)", ifname)
	rxChart.Data = make([][]float64, 1)
	rxChart.Data[0] = []float64{0}
	rxChart.DataLabels = []string{"RX"}
	rxChart.LineColors[0] = ui.ColorRed
	rxChart.DotMarkerRune = '•'
	rxChart.AxesColor = ui.ColorWhite
	rxChart.SetRect(0, 0, 100, 12)

	txChart := widgets.NewPlot()
	txChart.Title = "Transmit Traffic (Kbps)"
	txChart.Data = make([][]float64, 1)
	txChart.Data[0] = []float64{0}
	txChart.DataLabels = []string{"TX"}
	txChart.LineColors[0] = ui.ColorBlue
	txChart.DotMarkerRune = '•'
	txChart.AxesColor = ui.ColorWhite
	txChart.SetRect(0, 12, 100, 24)

	stats := widgets.NewParagraph()
	stats.Title = "Statistics"
	stats.Text = "Initializing..."
	stats.SetRect(0, 24, 100, 32)

	maxDataPoints := 155
	rxHistory := []float64{0, 0}
	txHistory := []float64{0, 0}

	var prevStats *InterfaceStats
	paused := false

	rxChart.Data[0] = []float64{0, 0}
	txChart.Data[0] = []float64{0, 0}

	func() {
		defer func() {
			if r := recover(); r != nil {
				return
			}
		}()
		ui.Render(rxChart, txChart, stats)
	}()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	uiEvents := ui.PollEvents()

	for {
		select {
		case e := <-uiEvents:
			switch e.ID {
			case "q", "<C-c>":
				return
			case "r":
				rxHistory = []float64{0, 0}
				txHistory = []float64{0, 0}
				rxChart.Data = make([][]float64, 1)
				rxChart.Data[0] = []float64{0, 0}
				txChart.Data = make([][]float64, 1)
				txChart.Data[0] = []float64{0, 0}
				prevStats = nil
				func() {
					defer func() {
						if r := recover(); r != nil {
							return
						}
					}()
					ui.Render(rxChart, txChart, stats)
				}()
			case "p":
				paused = !paused
				if paused {
					stats.Title = "Statistics (PAUSED)"
				} else {
					stats.Title = "Statistics"
				}
				func() {
					defer func() {
						if r := recover(); r != nil {
							return
						}
					}()
					ui.Render(rxChart, txChart, stats)
				}()
			}

		case <-ticker.C:
			if paused {
				continue
			}

			currentStats := getVPPInterfaceStats(ifname)

			var rxBps, txBps, rxPps, txPps float64

			if prevStats != nil {
				rxBps = float64(currentStats.RxBytes-prevStats.RxBytes) * 8.0
				txBps = float64(currentStats.TxBytes-prevStats.TxBytes) * 8.0

				rxPps = float64(currentStats.RxPackets - prevStats.RxPackets)
				txPps = float64(currentStats.TxPackets - prevStats.TxPackets)
			}

			rxHistory = append(rxHistory, rxBps/1e3)
			txHistory = append(txHistory, txBps/1e3)
			if len(rxHistory) > maxDataPoints {
				rxHistory = rxHistory[1:]
				txHistory = txHistory[1:]
			}

			if len(rxHistory) >= 2 {
				if len(rxChart.Data) == 0 {
					rxChart.Data = make([][]float64, 1)
					txChart.Data = make([][]float64, 1)
				}
				rxChart.Data[0] = make([]float64, len(rxHistory))
				txChart.Data[0] = make([]float64, len(txHistory))
				copy(rxChart.Data[0], rxHistory)
				copy(txChart.Data[0], txHistory)
			} else {
				rxChart.Data = make([][]float64, 1)
				rxChart.Data[0] = []float64{0, 0}
				txChart.Data = make([][]float64, 1)
				txChart.Data[0] = []float64{0, 0}
			}

			rxRate, rxUnit := formatTraffic(rxBps)
			txRate, txUnit := formatTraffic(txBps)

			statsText := fmt.Sprintf("RX: %.2f %s | TX: %.2f %s | Link Speed: %.1f Gbps\n", rxRate, rxUnit, txRate, txUnit, currentStats.LinkSpeedGbps)
			statsText += fmt.Sprintf("Packets/sec: %.0f pps (RX), %.0f pps (TX)\n", rxPps, txPps)
			statsText += fmt.Sprintf("Drops: %d | Errors: %d\n", currentStats.Drops, currentStats.Errors)
			statsText += "\nPress 'q' to exit, 'r' to reset, 'p' to pause/resume"
			stats.Text = statsText

			prevStats = &currentStats

			termWidth, termHeight := ui.TerminalDimensions()
			rxChart.SetRect(0, 0, termWidth, (termHeight-7)/2)
			txChart.SetRect(0, (termHeight-7)/2, termWidth, termHeight-7)
			stats.SetRect(0, termHeight-7, termWidth, termHeight)

			func() {
				defer func() {
					if r := recover(); r != nil {
						return
					}
				}()
				ui.Render(rxChart, txChart, stats)
			}()
		}
	}
}

func getVPPInterfaceStats(ifname string) InterfaceStats {
	stats := InterfaceStats{}

	cmd := exec.Command("vppctl", "show", "interface", ifname)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return stats
	}

	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		lineTrimmed := strings.TrimSpace(line)
		fields := strings.Fields(lineTrimmed)

		if len(fields) == 0 {
			continue
		}

		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "rx" && fields[i+1] == "packets" && i+2 < len(fields) {
				if val, err := strconv.ParseUint(fields[i+2], 10, 64); err == nil {
					stats.RxPackets = val
				}
			}
			if fields[i] == "rx" && fields[i+1] == "bytes" && i+2 < len(fields) {
				if val, err := strconv.ParseUint(fields[i+2], 10, 64); err == nil {
					stats.RxBytes = val
				}
			}
			if fields[i] == "tx" && fields[i+1] == "packets" && i+2 < len(fields) {
				if val, err := strconv.ParseUint(fields[i+2], 10, 64); err == nil {
					stats.TxPackets = val
				}
			}
			if fields[i] == "tx" && fields[i+1] == "bytes" && i+2 < len(fields) {
				if val, err := strconv.ParseUint(fields[i+2], 10, 64); err == nil {
					stats.TxBytes = val
				}
			}
			if fields[i] == "drops" && i+1 < len(fields) {
				if val, err := strconv.ParseUint(fields[i+1], 10, 64); err == nil {
					stats.Drops += val
				}
			}
		}

		if strings.Contains(lineTrimmed, "rx-error") || strings.Contains(lineTrimmed, "tx-error") {
			for i, field := range fields {
				if (field == "rx-error" || field == "tx-error") && i+1 < len(fields) {
					if errorCount, err := strconv.ParseUint(fields[i+1], 10, 64); err == nil {
						stats.Errors += errorCount
					}
				}
			}
		}
	}

	stats.LinkSpeedGbps = getLinkSpeedFromLinux(ifname)

	return stats
}

func getLinkSpeedFromLinux(vppIfname string) float64 {

	maxSpeed := 0.0

	lsCmd := exec.Command("ip", "netns", "exec", "dataplane", "ls", "/sys/class/net")
	output, err := lsCmd.CombinedOutput()
	if err != nil {
		return 1.0
	}

	linuxInterfaces := strings.Fields(string(output))

	for _, linuxIf := range linuxInterfaces {
		if linuxIf == "lo" {
			continue
		}

		cmd := exec.Command("ip", "netns", "exec", "dataplane", "ethtool", linuxIf)
		if output, err := cmd.CombinedOutput(); err == nil {
			lines := strings.Split(string(output), "\n")
			for _, line := range lines {
				if strings.Contains(line, "Speed:") {
					fields := strings.Fields(line)
					for i, field := range fields {
						if field == "Speed:" && i+1 < len(fields) {
							speedStr := fields[i+1]
							speedStr = strings.TrimSuffix(speedStr, "Mb/s")
							speedStr = strings.TrimSuffix(speedStr, "Gb/s")
							if speed, err := strconv.ParseFloat(speedStr, 64); err == nil {
								var detectedSpeed float64
								if strings.Contains(fields[i+1], "Gb/s") {
									detectedSpeed = speed
								} else if strings.Contains(fields[i+1], "Mb/s") {
									detectedSpeed = speed / 1000.0
								}
								if detectedSpeed > maxSpeed {
									maxSpeed = detectedSpeed
								}
							}
						}
					}
				}
			}
		}

		cmd2 := exec.Command("ip", "netns", "exec", "dataplane", "cat", fmt.Sprintf("/sys/class/net/%s/speed", linuxIf))
		if output, err := cmd2.CombinedOutput(); err == nil {
			speedMbps, _ := strconv.ParseFloat(strings.TrimSpace(string(output)), 64)
			speedGbps := speedMbps / 1000.0
			if speedGbps > 0 && speedGbps > maxSpeed {
				maxSpeed = speedGbps
			}
		}
	}

	if maxSpeed == 0.01 {
		maxSpeed = 1.0
	}

	if maxSpeed > 0 {
		return maxSpeed
	}
	return 1.0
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

func handleSecuritySetCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: set security <firewall|fail2ban|rate-limit>")
		return
	}

	switch args[0] {
	case "firewall":
		if len(args) < 2 {
			fmt.Println("Usage: set security firewall <enable|disable|rule>")
			return
		}

		switch args[1] {
		case "enable":
			if err := security.EnableFirewall(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to enable firewall: %v", err))
			} else {
				fmt.Println("Firewall enabled successfully")
				auditLogInfo("Firewall enabled")
			}

		case "disable":
			if err := security.DisableFirewall(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to disable firewall: %v", err))
			} else {
				fmt.Println("Firewall disabled successfully")
				auditLogInfo("Firewall disabled")
			}

		case "rule":
			if len(args) < 3 {
				fmt.Println("Usage: set security firewall rule <name> protocol <tcp|udp> port <port> [src-address <ip/cidr>] action <accept|drop>")
				fmt.Println("\nExamples:")
				fmt.Println("  set security firewall rule api-server protocol tcp port 8080 action accept")
				fmt.Println("  set security firewall rule mgmt-only protocol tcp port 8080 src-address 10.0.0.0/8 action accept")
				return
			}

			ruleName := args[2]
			protocol := ""
			port := ""
			srcAddress := ""
			action := ""

			i := 3
			for i < len(args) {
				switch args[i] {
				case "protocol":
					if i+1 < len(args) {
						protocol = args[i+1]
						i += 2
					} else {
						fmt.Println("Error: protocol requires a value")
						return
					}
				case "port":
					if i+1 < len(args) {
						port = args[i+1]
						i += 2
					} else {
						fmt.Println("Error: port requires a value")
						return
					}
				case "src-address":
					if i+1 < len(args) {
						srcAddress = args[i+1]
						i += 2
					} else {
						fmt.Println("Error: src-address requires a value")
						return
					}
				case "action":
					if i+1 < len(args) {
						action = args[i+1]
						i += 2
					} else {
						fmt.Println("Error: action requires a value")
						return
					}
				default:
					fmt.Printf("Error: unknown parameter '%s'\n", args[i])
					return
				}
			}

			if action == "" {
				fmt.Println("Error: action is required")
				fmt.Println("Usage: set security firewall rule <name> protocol <tcp|udp> port <port> [src-address <ip/cidr>] action <accept|drop>")
				return
			}

			if protocol == "" || port == "" {
				fmt.Println("Error: protocol and port are required")
				fmt.Println("Usage: set security firewall rule <name> protocol <tcp|udp> port <port> [src-address <ip/cidr>] action <accept|drop>")
				return
			}

			if security.RuleBlocksManagement(protocol, port, srcAddress, action) {
				fmt.Printf("Warning: rule '%s' would block SSH access to this router\n", ruleName)
				fmt.Println("Recovery requires console access")
				fmt.Print("Continue? (Y/N): ")
				reader := bufio.NewReader(os.Stdin)
				response, _ := reader.ReadString('\n')
				response = strings.TrimSpace(strings.ToUpper(response))
				if response != "Y" && response != "YES" {
					fmt.Println("Aborted")
					return
				}
			}

			if err := security.AddFirewallRule(ruleName, protocol, port, srcAddress, action); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to add firewall rule: %v", err))
			} else {
				fmt.Printf("Firewall rule '%s' added successfully\n", ruleName)
				auditLogInfo(fmt.Sprintf("Added firewall rule: %s", ruleName))
			}

		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
		}

	case "fail2ban":
		if len(args) < 2 {
			fmt.Println("Usage: set security fail2ban <enable|disable|maxretry|bantime>")
			return
		}

		switch args[1] {
		case "enable":
			if err := security.EnableFail2ban(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to enable fail2ban: %v", err))
			} else {
				fmt.Println("Fail2ban enabled successfully")
				auditLogInfo("Fail2ban enabled")
			}

		case "disable":
			if err := security.DisableFail2ban(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to disable fail2ban: %v", err))
			} else {
				fmt.Println("Fail2ban disabled successfully")
				auditLogInfo("Fail2ban disabled")
			}

		case "maxretry":
			if len(args) < 3 {
				fmt.Println("Usage: set security fail2ban maxretry <number>")
				return
			}
			maxRetry, err := strconv.Atoi(args[2])
			if err != nil {
				fmt.Printf("Error: Invalid number: %v\n", err)
				return
			}

			if err := security.SetMaxRetry(maxRetry); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set maxretry: %v", err))
			} else {
				fmt.Printf("Fail2ban maxretry set to %d\n", maxRetry)
				auditLogInfo(fmt.Sprintf("Set fail2ban maxretry: %d", maxRetry))
			}

		case "bantime":
			if len(args) < 3 {
				fmt.Println("Usage: set security fail2ban bantime <seconds>")
				return
			}
			bantime, err := strconv.Atoi(args[2])
			if err != nil {
				fmt.Printf("Error: Invalid number: %v\n", err)
				return
			}

			if err := security.SetBanTime(bantime); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set bantime: %v", err))
			} else {
				fmt.Printf("Fail2ban bantime set to %d seconds\n", bantime)
				auditLogInfo(fmt.Sprintf("Set fail2ban bantime: %d", bantime))
			}

		default:
			fmt.Printf("unknown input `%s?'\n", args[1])
		}

	case "rate-limit":
		if len(args) < 2 {
			fmt.Println("Usage: set security rate-limit ssh <connections-per-minute>")
			return
		}

		if args[1] != "ssh" {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}

		if len(args) < 3 {
			fmt.Println("Usage: set security rate-limit ssh <connections-per-minute>")
			return
		}

		limit, err := strconv.Atoi(args[2])
		if err != nil {
			fmt.Printf("Error: Invalid number: %v\n", err)
			return
		}

		if err := security.SetSSHRateLimit(limit); err != nil {
			fmt.Printf("Error: %v\n", err)
			auditLogError(fmt.Sprintf("Failed to set SSH rate limit: %v", err))
			return
		}

		fmt.Printf("SSH rate limit set to %d connections/minute\n", limit)
		auditLogInfo(fmt.Sprintf("Set SSH rate limit: %d connections/minute", limit))

	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func handleServiceSetCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: set service <ssh|snmp> ...")
		return
	}

	switch args[0] {
	case "ssh":
		if len(args) < 2 {
			fmt.Println("Usage: set service ssh <port|root-login|password-auth|listen-address> <value>")
			return
		}

		switch args[1] {
		case "port":
			if len(args) < 3 {
				fmt.Println("Usage: set service ssh port <1-65535>")
				return
			}
			port, err := strconv.Atoi(args[2])
			if err != nil || port < 1 || port > 65535 {
				fmt.Println("Error: Invalid port number (1-65535)")
				return
			}
			if err := security.SetSSHPort(port); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set SSH port: %v", err))
			} else {
				fmt.Printf("SSH port set to %d\n", port)
				auditLogInfo(fmt.Sprintf("SSH port changed to %d", port))
			}

		case "root-login":
			if len(args) < 3 {
				fmt.Println("Usage: set service ssh root-login <enable|disable>")
				return
			}
			switch args[2] {
			case "enable":
				if err := security.SetRootLogin(true); err != nil {
					fmt.Printf("Error: %v\n", err)
					auditLogError(fmt.Sprintf("Failed to enable root login: %v", err))
				} else {
					fmt.Println("Root login enabled")
					auditLogInfo("SSH root login enabled")
				}
			case "disable":
				if err := security.SetRootLogin(false); err != nil {
					fmt.Printf("Error: %v\n", err)
					auditLogError(fmt.Sprintf("Failed to disable root login: %v", err))
				} else {
					fmt.Println("Root login disabled")
					auditLogInfo("SSH root login disabled")
				}
			default:
				fmt.Println("Usage: set service ssh root-login <enable|disable>")
			}

		case "password-auth":
			if len(args) < 3 {
				fmt.Println("Usage: set service ssh password-auth <enable|disable>")
				return
			}
			switch args[2] {
			case "enable":
				if err := security.EnablePasswordAuth(); err != nil {
					fmt.Printf("Error: %v\n", err)
					auditLogError(fmt.Sprintf("Failed to enable password auth: %v", err))
				} else {
					fmt.Println("SSH password authentication enabled")
					auditLogInfo("SSH password authentication enabled")
				}
			case "disable":
				if err := security.DisablePasswordAuth(); err != nil {
					fmt.Printf("Error: %v\n", err)
					auditLogError(fmt.Sprintf("Failed to disable password auth: %v", err))
				} else {
					fmt.Println("SSH password authentication disabled")
					auditLogInfo("SSH password authentication disabled")
				}
			default:
				fmt.Println("Usage: set service ssh password-auth <enable|disable>")
			}

		case "listen-address":
			if len(args) < 3 {
				fmt.Println("Usage: set service ssh listen-address <ip-address>")
				return
			}
			if err := security.SetListenAddress(args[2]); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set SSH listen address: %v", err))
			} else {
				fmt.Printf("SSH listen address set to %s\n", args[2])
				auditLogInfo(fmt.Sprintf("SSH listen address set to %s", args[2]))
			}

		case "key":
			if len(args) < 4 {
				fmt.Println("Usage: set service ssh key <username> <public-key>")
				return
			}
			username := args[2]
			publicKey := strings.Trim(strings.Join(args[3:], " "), "\"")
			if err := security.AddSSHKey(username, publicKey); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to add SSH key for %s: %v", username, err))
			} else {
				fmt.Printf("SSH public key added for user '%s'\n", username)
				auditLogInfo(fmt.Sprintf("Added SSH key for user: %s", username))
			}

		default:
			fmt.Printf("unknown input '%s?'\n", args[1])
		}

	case "snmp":
		if len(args) < 2 {
			fmt.Println("Usage: set service snmp <enable|disable|community|location|contact> ...")
			return
		}

		switch args[1] {
		case "enable":
			if err := snmp.EnableSNMP(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to enable SNMP: %v", err))
			} else {
				fmt.Println("SNMP agent enabled")
				auditLogInfo("SNMP agent enabled")
			}

		case "disable":
			if err := snmp.DisableSNMP(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to disable SNMP: %v", err))
			} else {
				fmt.Println("SNMP agent disabled")
				auditLogInfo("SNMP agent disabled")
			}

		case "community":
			if len(args) < 3 {
				fmt.Println("Usage: set service snmp community <string>")
				return
			}
			if err := snmp.SetCommunity(args[2]); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set SNMP community: %v", err))
			} else {
				fmt.Printf("SNMP community set to '%s'\n", args[2])
				auditLogInfo(fmt.Sprintf("SNMP community changed to %s", args[2]))
			}

		case "location":
			if len(args) < 3 {
				fmt.Println("Usage: set service snmp location <string>")
				return
			}
			location := strings.Join(args[2:], " ")
			if err := snmp.SetLocation(location); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set SNMP location: %v", err))
			} else {
				fmt.Printf("SNMP location set to '%s'\n", location)
				auditLogInfo(fmt.Sprintf("SNMP location set to %s", location))
			}

		case "contact":
			if len(args) < 3 {
				fmt.Println("Usage: set service snmp contact <string>")
				return
			}
			contact := strings.Join(args[2:], " ")
			if err := snmp.SetContact(contact); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to set SNMP contact: %v", err))
			} else {
				fmt.Printf("SNMP contact set to '%s'\n", contact)
				auditLogInfo(fmt.Sprintf("SNMP contact set to %s", contact))
			}

		default:
			fmt.Printf("unknown input '%s?'\n", args[1])
		}

	default:
		fmt.Printf("unknown input '%s?'\n", args[0])
	}
}

func handleServiceDeleteCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: delete service <ssh|snmp> [parameter]")
		return
	}

	switch args[0] {
	case "ssh":
		if len(args) < 2 {
			fmt.Println("Usage: delete service ssh <port|root-login|password-auth|listen-address>")
			return
		}

		switch args[1] {
		case "port":
			if err := security.SetSSHPort(22); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset SSH port: %v", err))
			} else {
				fmt.Println("SSH port reset to default (22)")
				auditLogInfo("SSH port reset to default (22)")
			}

		case "root-login":
			if err := security.SetRootLogin(false); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset root login: %v", err))
			} else {
				fmt.Println("SSH root-login reset to default (disabled)")
				auditLogInfo("SSH root-login reset to default")
			}

		case "password-auth":
			if err := security.EnablePasswordAuth(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset password auth: %v", err))
			} else {
				fmt.Println("SSH password-auth reset to default (enabled)")
				auditLogInfo("SSH password-auth reset to default")
			}

		case "listen-address":
			if err := security.ResetSSHListenAddress(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset SSH listen address: %v", err))
			} else {
				fmt.Println("SSH listen-address reset to default (0.0.0.0, ::)")
				auditLogInfo("SSH listen-address reset to default")
			}

		case "key":
			if len(args) < 3 {
				fmt.Println("Usage: delete service ssh key <username>")
				return
			}
			username := args[2]
			if err := security.DeleteSSHKey(username); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to delete SSH key for %s: %v", username, err))
			} else {
				fmt.Printf("SSH keys deleted for user '%s'\n", username)
				auditLogInfo(fmt.Sprintf("Deleted SSH keys for user: %s", username))
			}

		default:
			fmt.Printf("unknown input '%s?'\n", args[1])
		}

	case "snmp":
		if len(args) < 2 {
			if err := snmp.DisableSNMP(); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to disable SNMP: %v", err))
			} else {
				fmt.Println("SNMP service disabled")
				auditLogInfo("SNMP service disabled")
			}
			return
		}

		switch args[1] {
		case "community":
			if err := snmp.SetCommunity("public"); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset SNMP community: %v", err))
			} else {
				fmt.Println("SNMP community reset to default (public)")
				auditLogInfo("SNMP community reset to default")
			}

		case "location":
			if err := snmp.SetLocation(""); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset SNMP location: %v", err))
			} else {
				fmt.Println("SNMP location removed")
				auditLogInfo("SNMP location removed")
			}

		case "contact":
			if err := snmp.SetContact(""); err != nil {
				fmt.Printf("Error: %v\n", err)
				auditLogError(fmt.Sprintf("Failed to reset SNMP contact: %v", err))
			} else {
				fmt.Println("SNMP contact removed")
				auditLogInfo("SNMP contact removed")
			}

		default:
			fmt.Printf("unknown input '%s?'\n", args[1])
		}

	default:
		fmt.Printf("unknown input '%s?'\n", args[0])
	}
}

func handleSecurityShowCommands(args []string) {
	if len(args) == 0 {
		fmt.Println()
		fmt.Println("Security Status")

		status, _ := security.GetFirewallStatus()
		fmt.Println("Firewall:")
		for _, line := range strings.Split(status, "\n") {
			if strings.TrimSpace(line) != "" {
				fmt.Println("  " + line)
			}
		}
		fmt.Println()

		f2bStatus, _ := security.GetFail2banStatus()
		fmt.Println("Fail2ban:")
		for _, line := range strings.Split(f2bStatus, "\n") {
			if strings.TrimSpace(line) != "" {
				fmt.Println("  " + line)
			}
		}
		return
	}

	switch args[0] {
	case "firewall":
		if len(args) >= 2 {
			switch args[1] {
			case "status":
				status, err := security.GetFirewallStatus()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Printf("Firewall Status: %s\n", status)
				}

			case "rules":
				rules, err := security.ListFirewallRules()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(rules)
				}

			case "counters":
				counters, err := security.GetFirewallCounters()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(counters)
				}

			default:
				status, _ := security.GetFirewallStatus()
				fmt.Printf("Firewall Status: %s\n", status)
			}
		} else {
			status, _ := security.GetFirewallStatus()
			fmt.Printf("Firewall Status: %s\n", status)
		}

	case "fail2ban":
		if len(args) >= 2 {
			switch args[1] {
			case "status":
				status, err := security.GetFail2banStatus()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(status)
				}

			case "banned":
				banned, err := security.GetBannedIPs()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(banned)
				}

			default:
				status, _ := security.GetFail2banStatus()
				fmt.Println(status)
			}
		} else {
			status, _ := security.GetFail2banStatus()
			fmt.Println(status)
		}

	default:
		fmt.Printf("unknown input '%s?'\n", args[0])
	}
}

func handleSecurityDeleteCommands(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: delete security firewall rule <name>")
		return
	}

	switch args[0] {
	case "firewall":
		if len(args) < 3 || args[1] != "rule" {
			fmt.Println("Usage: delete security firewall rule <name>")
			return
		}
		ruleName := args[2]

		if err := security.DeleteFirewallRule(ruleName); err != nil {
			fmt.Printf("Error: %v\n", err)
			auditLogError(fmt.Sprintf("Failed to delete firewall rule %s: %v", ruleName, err))
		} else {
			fmt.Printf("Firewall rule '%s' deleted\n", ruleName)
			auditLogInfo(fmt.Sprintf("Deleted firewall rule: %s", ruleName))
		}

	default:
		fmt.Printf("unknown input '%s?'\n", args[0])
	}
}

func handleServiceShowCommands(args []string) {
	if len(args) == 0 {
		fmt.Println()
		fmt.Println("Service Status")

		fmt.Println("SSH Service:")
		sshCmd := exec.Command("systemctl", "is-active", "ssh-dataplane.service")
		if sshOutput, err := sshCmd.CombinedOutput(); err == nil && strings.TrimSpace(string(sshOutput)) == "active" {
			fmt.Println("  Status: active (running in dataplane namespace)")
		} else {
			fmt.Println("  Status: inactive")
		}
		sshConfig, _ := security.GetSSHConfig()
		for _, line := range strings.Split(sshConfig, "\n") {
			if strings.TrimSpace(line) != "" {
				fmt.Println("  " + line)
			}
		}
		fmt.Println()

		fmt.Println("SNMP Service:")
		snmpCmd := exec.Command("systemctl", "is-active", "snmpd-dataplane.service")
		if snmpOutput, err := snmpCmd.CombinedOutput(); err == nil && strings.TrimSpace(string(snmpOutput)) == "active" {
			fmt.Println("  Status: active (running in dataplane namespace)")
			snmpConfig, _ := snmp.GetSNMPConfig()
			for _, line := range strings.Split(snmpConfig, "\n") {
				if strings.TrimSpace(line) != "" {
					fmt.Println("  " + line)
				}
			}
		} else {
			fmt.Println("  Status: inactive (disabled)")
		}
		fmt.Println()
		return
	}

	switch args[0] {
	case "ssh":
		config, err := security.GetSSHConfig()
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		} else {
			fmt.Println(config)
		}

	case "snmp":
		if len(args) >= 2 {
			switch args[1] {
			case "status":
				status, err := snmp.GetSNMPStatus()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(status)
				}
			case "config":
				config, err := snmp.GetSNMPConfig()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(config)
				}
			case "statistics":
				stats, err := snmp.GetStatistics()
				if err != nil {
					fmt.Printf("Error: %v\n", err)
				} else {
					fmt.Println(stats)
				}
			default:
				status, _ := snmp.GetSNMPStatus()
				fmt.Println(status)
			}
		} else {
			status, err := snmp.GetSNMPStatus()
			if err != nil {
				fmt.Printf("Error: %v\n", err)
			} else {
				fmt.Println(status)
			}
		}

	default:
		fmt.Printf("unknown input '%s?'\n", args[0])
	}
}
