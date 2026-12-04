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
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
	"gopkg.in/yaml.v3"
)

const tailVppHeader = "comment { FloofOS saved VPP commands, written by floof-cli at commit }"

var (
	tailVppFile          = "/etc/vpp/config/tail.vpp"
	headVppFile          = "/etc/vpp/config/head.vpp"
	vppRestoreMarker     = "/run/floofctl/vpp-restore-pending"
	pendingVPPChanges    []vppChange
	wireguardPeerHeader  = regexp.MustCompile(`^\[(\d+)\] endpoint:\[[^\]]*\] (\S+) `)
	wireguardKeyLine     = regexp.MustCompile(`^\[\d+\] (\S+) src:\S+ port:\d+ private-key:(\S+)`)
	vppInstancePattern   = regexp.MustCompile(`^([a-z]+)(\d+)(\.|$)`)
	vppOperationalPaths  = []string{"show", "clear", "test", "ping", "trace", "pcap", "packet-generator", "event-logger", "memory-trace", "save", "exec", "echo", "define", "undefine", "history", "q", "quit", "comment", "wait", "binary-api", "api trace", "monitor", "dump", "suspend", "kill", "debug", "arping", "http cli client", "http client", "vperf", "udp-echo", "tcp debug", "tcp replay scoreboard", "dpdk trace save", "selog", "sasc pcap", "session replay fifo", "ikev2 initiate", "ipfix flush", "l2fib flush-mac", "one statistics flush", "nat44 del session", "nat44 ei del session", "nat44 ei del user", "nat44 ei ha flush", "nat44 ei ha resync", "det44 close session", "cnat purge", "lb flush vip", "policer reset", "soft-rss clear", "sr pt show iface", "device reset", "buffer metadata tracking", "set terminal", "set clock adjust", "set trace", "set pcap filter function", "set bpf trace filter", "classify filter", "test-url-handler"}
	vppFirewallPaths     = []string{"set acl-plugin acl", "delete acl-plugin acl", "set acl-plugin interface"}
	vppcfgPaths          = []string{"create loopback interface", "delete loopback interface", "loopback create-interface", "loopback delete-interface", "create sub-interfaces", "delete sub-interface", "create bond", "delete bond", "bond add", "bond del", "create bridge-domain", "create tap", "delete tap", "create vxlan tunnel", "sflow", "set bridge-domain flood", "set bridge-domain forward", "set bridge-domain learn", "set bridge-domain mac-age", "set bridge-domain uu-flood", "set bridge-domain arp term", "set bridge-domain arp-ufwd"}
	vppcfgInterfacePaths = []string{"lcp create", "lcp delete", "set interface ip address", "set interface state", "set interface mtu", "set interface mac address", "set interface unnumbered", "set interface mpls", "set interface l2 bridge", "set interface l2 xconnect", "set interface l2 tag-rewrite", "set interface l3"}
	vppTablePaths        = []string{"set interface ip table", "set interface ip6 table"}
	vppUnstableCreators  = []string{"create gre tunnel", "create ipip tunnel", "create 6rd tunnel", "create geneve tunnel", "create gtpu tunnel", "create l2tpv3 tunnel", "create vxlan-gpe tunnel", "create pppoe session", "create vhost-user", "create interface", "create packet-generator interface", "bvi create", "pipe create", "wireguard create", "ipsec itf create", "mpls tunnel", "pvti interface create", "device create-interface", "device create-secondary-interface"}
	vppLeafPaths         = []string{"ip route", "ip mroute", "mpls local-label", "ip neighbor", "set ip neighbor", "l2fib", "sr steer", "sr mpls steer", "set interface ip address", "set interface state", "set interface promiscuous", "set interface mpls"}
	vppPinnedCreators    = map[string]string{"wireguard create": "wg", "create gre tunnel": "gre", "create ipip tunnel": "ipip", "bvi create": "bvi", "pipe create": "pipe", "ipsec itf create": "ipsec"}
	vppPairWords         = map[string]bool{"add": true, "create": true, "set": true, "enable": true, "on": true, "up": true, "bind": true, "register": true}
	vppToggleOffWords    = map[string]bool{"disable": true, "off": true, "down": true}
	vppDestructiveWords  = map[string]bool{"del": true, "delete": true, "remove": true, "unbind": true, "unapply": true, "deregister": true}
)

type vppChange struct {
	command string
	created []string
	deleted []string
	peer    []string
}

type vppJournal struct {
	lines      []string
	covered    map[string]bool
	head       map[string]bool
	interfaces map[string]bool
	notes      []string
}

func vppCommandPath(tokens []string) string {
	for cut := len(tokens); cut >= 1; cut-- {
		path := strings.Join(tokens[:cut], " ")
		if _, found := vppCommands[path]; found {
			return path
		}
	}
	return ""
}

func vppPathIn(path string, paths []string) bool {
	for _, candidate := range paths {
		if path == candidate || strings.HasPrefix(path, candidate+" ") {
			return true
		}
	}
	return false
}

func isVPPConfigCommand(args []string) bool {
	path := vppCommandPath(args)
	return path != "" && !vppPathIn(path, vppOperationalPaths)
}

func vppCommandFailed(path, output string) bool {
	if vppFailed(output) {
		return true
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), path+": ") {
			return true
		}
	}
	return false
}

func missingNames(from, in []string) []string {
	present := map[string]bool{}
	for _, name := range in {
		present[name] = true
	}
	var missing []string
	for _, name := range from {
		if !present[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

func hasToken(tokens []string, word string) bool {
	for _, token := range tokens {
		if token == word {
			return true
		}
	}
	return false
}

func runVPPConfigCommand(args []string) {
	if len(args) >= 3 && args[0] == "ip" && args[1] == "route" && args[2] == "add" {
		fmt.Println("Note: this route stays in the VPP FIB only, the router's own traffic will not use it")
		fmt.Println("      use 'set routing-options static route' to install it through BIRD")
	}

	path := vppCommandPath(args)
	var peer []string
	if path == "wireguard peer remove" && len(args) == 4 {
		peer = wireguardPeer(args[3])
	}

	before := vppInterfaceNames()
	output := vppctl(args...)
	if strings.TrimSpace(output) != "" {
		printWithPager(output)
	}
	if vppCommandFailed(path, output) {
		lastCommandFailed = true
		return
	}
	after := vppInterfaceNames()

	change := vppChange{command: strings.Join(args, " "), created: missingNames(after, before), deleted: missingNames(before, after), peer: peer}
	change.command = pinVPPInstance(path, change.command, change.created)
	if path == "wireguard create" {
		change.command = keepWireguardKey(change.command, change.created)
	}
	pendingVPPChanges = append(pendingVPPChanges, change)
	hasUnsavedChanges = true
}

func pinVPPInstance(path, command string, created []string) string {
	prefix := vppPinnedCreators[path]
	if prefix == "" || hasToken(strings.Fields(command), "instance") {
		return command
	}
	for _, name := range created {
		if match := vppInstancePattern.FindStringSubmatch(name); match != nil && match[1] == prefix {
			return command + " instance " + match[2]
		}
	}
	return command
}

func keepWireguardKey(command string, created []string) string {
	tokens := strings.Fields(command)
	if !hasToken(tokens, "generate-key") {
		return command
	}
	for _, line := range strings.Split(vppctl("show", "wireguard", "interface"), "\n") {
		match := wireguardKeyLine.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil || !hasToken(created, match[1]) {
			continue
		}
		var kept []string
		for _, token := range tokens {
			if token == "generate-key" {
				kept = append(kept, "private-key", match[2])
				continue
			}
			kept = append(kept, token)
		}
		return strings.Join(kept, " ")
	}
	return command
}

func wireguardPeer(index string) []string {
	current, ifname := "", ""
	for _, line := range strings.Split(vppctl("show", "wireguard", "peer"), "\n") {
		if match := wireguardPeerHeader.FindStringSubmatch(line); match != nil {
			current, ifname = match[1], match[2]
			continue
		}
		trimmed := strings.TrimSpace(line)
		if current == index && strings.HasPrefix(trimmed, "public key:") {
			if fields := strings.Fields(strings.TrimPrefix(trimmed, "public key:")); len(fields) > 0 {
				return []string{ifname, fields[0]}
			}
		}
	}
	return nil
}

func readTailJournal() []string {
	data, err := os.ReadFile(tailVppFile)
	if err != nil {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.Join(strings.Fields(line), " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "comment ") {
			continue
		}
		lines = append(lines, trimmed)
	}
	return lines
}

func writeTailJournal(lines []string) error {
	content := tailVppHeader + "\n"
	for _, line := range lines {
		content += line + "\n"
	}
	if err := os.MkdirAll(filepath.Dir(tailVppFile), 0755); err != nil {
		return err
	}
	return os.WriteFile(tailVppFile, []byte(content), 0644)
}

func vppcfgInterfaces() map[string]bool {
	names := map[string]bool{}
	data, err := os.ReadFile(vppcfgDumpFile)
	if err != nil {
		return names
	}
	var dump struct {
		Loopbacks     map[string]interface{} `yaml:"loopbacks"`
		BondEthernets map[string]interface{} `yaml:"bondethernets"`
		VXLANTunnels  map[string]interface{} `yaml:"vxlan_tunnels"`
		Taps          map[string]interface{} `yaml:"taps"`
		Interfaces    map[string]struct {
			SubInterfaces map[int]interface{} `yaml:"sub-interfaces"`
		} `yaml:"interfaces"`
	}
	if yaml.Unmarshal(data, &dump) != nil {
		return names
	}
	for _, group := range []map[string]interface{}{dump.Loopbacks, dump.BondEthernets, dump.VXLANTunnels, dump.Taps} {
		for name := range group {
			names[name] = true
		}
	}
	for name, iface := range dump.Interfaces {
		names[name] = true
		for id := range iface.SubInterfaces {
			names[name+"."+strconv.Itoa(id)] = true
		}
	}
	return names
}

func headCommands() map[string]bool {
	commands := map[string]bool{}
	data, err := os.ReadFile(headVppFile)
	if err != nil {
		return commands
	}
	for _, line := range strings.Split(string(data), "\n") {
		if trimmed := strings.Join(strings.Fields(line), " "); trimmed != "" {
			commands[trimmed] = true
		}
	}
	return commands
}

func newVPPJournal(lines []string, live bool) *vppJournal {
	journal := &vppJournal{covered: vppcfgInterfaces(), head: headCommands(), interfaces: map[string]bool{}}
	for name := range journal.covered {
		journal.interfaces[name] = true
	}
	if live {
		for _, name := range vppInterfaceNames() {
			journal.interfaces[name] = true
		}
	}
	for _, line := range lines {
		if vppCommandPath(strings.Fields(line)) == "" || !journal.skips(line, false) {
			journal.lines = append(journal.lines, line)
		}
	}
	return journal
}

func (j *vppJournal) mentionsCovered(tokens []string) bool {
	for _, token := range tokens {
		if j.covered[token] {
			return true
		}
	}
	return false
}

func (j *vppJournal) note(command, reason string) {
	j.notes = append(j.notes, fmt.Sprintf("note: '%s' is applied but not saved, %s", command, reason))
}

func (j *vppJournal) skips(command string, report bool) bool {
	tokens := strings.Fields(command)
	path := vppCommandPath(tokens)
	typedMTU := path == "set interface mtu" && len(tokens) > 3 && (tokens[3] == "ip4" || tokens[3] == "ip6" || tokens[3] == "mpls")

	switch {
	case path == "" || vppPathIn(path, vppOperationalPaths) || j.head[command]:
		return true
	case vppPathIn(path, vppFirewallPaths):
		if report {
			j.note(command, "ACLs are kept with 'set firewall filter'")
		}
		return true
	case vppPathIn(path, vppcfgPaths), vppPathIn(path, vppcfgInterfacePaths) && j.mentionsCovered(tokens) && !typedMTU:
		return true
	case vppPathIn(path, vppTablePaths) && j.mentionsCovered(tokens):
		if report {
			j.note(command, "at boot vppcfg restores the addresses of this interface before tail.vpp runs, and VPP refuses a table change on an interface with addresses")
		}
		return true
	}
	return false
}

func (j *vppJournal) appendCommand(command string) {
	tokens := strings.Fields(command)
	if hasToken(tokens, "sw_if_index") || hasToken(tokens, "sw-if-index") {
		j.note(command, "sw_if_index numbers change at boot, name the interface instead")
		return
	}
	j.lines = append(j.lines, command)
}

func vppBase(tokens []string) []string {
	var base []string
	for _, token := range tokens {
		if !vppPairWords[token] && !vppToggleOffWords[token] && !vppDestructiveWords[token] {
			base = append(base, token)
		}
	}
	return base
}

func vppRemoval(tokens []string) (bool, bool) {
	removal, destructive := false, false
	for _, token := range tokens {
		if vppDestructiveWords[token] {
			removal, destructive = true, true
		}
		if vppToggleOffWords[token] {
			removal = true
		}
	}
	return removal, destructive
}

func tokensEqual(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}

func scopedPrefix(entry, prefix []string) bool {
	return len(entry) > len(prefix) && tokensEqual(entry[:len(prefix)], prefix) && entry[len(prefix)] != "table"
}

func tokenAfter(tokens []string, keyword, fallback string) string {
	for index := 0; index+1 < len(tokens); index++ {
		if tokens[index] == keyword {
			return tokens[index+1]
		}
	}
	return fallback
}

func vppPinnedName(entry string) string {
	tokens := strings.Fields(entry)
	if removal, _ := vppRemoval(tokens); removal {
		return ""
	}
	switch vppCommandPath(tokens) {
	case "create interface memif":
		return "memif" + tokenAfter(tokens, "socket-id", "0") + "/" + tokenAfter(tokens, "id", "0")
	case "create host-interface":
		if name := tokenAfter(tokens, "name", ""); name != "" {
			return "host-" + name
		}
		return ""
	case "create packet-generator interface":
		if len(tokens) > 3 {
			return tokens[3]
		}
		return ""
	}
	prefix := vppPinnedCreators[vppCommandPath(tokens)]
	if prefix == "" {
		return ""
	}
	for index := 0; index+1 < len(tokens); index++ {
		if tokens[index] == "instance" {
			if _, err := strconv.Atoi(tokens[index+1]); err == nil {
				return prefix + tokens[index+1]
			}
		}
	}
	return ""
}

func vppUnstableCreator(entry string) bool {
	tokens := strings.Fields(entry)
	if removal, _ := vppRemoval(tokens); removal || vppPinnedName(entry) != "" {
		return false
	}
	return vppPathIn(vppCommandPath(tokens), vppUnstableCreators)
}

func (j *vppJournal) valueTokens(entry string) map[string]bool {
	tokens := strings.Fields(entry)
	path := vppCommandPath(tokens)
	keywords := map[string]bool{}
	if command := vppCommands[path]; command != nil {
		for _, keyword := range command.keywords {
			keywords[keyword] = true
		}
	}
	values := map[string]bool{}
	rest := tokens[len(strings.Fields(path)):]
	for index := 0; index < len(rest); index++ {
		token := rest[index]
		if token == "instance" {
			index++
			continue
		}
		if !keywords[token] && !j.interfaces[token] && !vppPairWords[token] && !vppToggleOffWords[token] && !vppDestructiveWords[token] {
			values[token] = true
		}
	}
	return values
}

func (j *vppJournal) removable(indexes map[int]bool) bool {
	for index := range indexes {
		line := j.lines[index]
		if vppUnstableCreator(line) {
			return false
		}
		if vppPinnedName(line) != "" || vppPathIn(vppCommandPath(strings.Fields(line)), vppLeafPaths) {
			continue
		}
		values := j.valueTokens(line)
		for later := index + 1; later < len(j.lines); later++ {
			if indexes[later] {
				continue
			}
			for _, token := range strings.Fields(j.lines[later]) {
				if values[token] {
					return false
				}
			}
		}
	}
	return true
}

func (j *vppJournal) without(indexes map[int]bool) {
	var kept []string
	for index, line := range j.lines {
		if !indexes[index] {
			kept = append(kept, line)
		}
	}
	j.lines = kept
}

func ownedBy(name, owner string) bool {
	return name == owner || strings.HasPrefix(name, owner+".")
}

func mentionsAny(line string, names []string) bool {
	for _, token := range strings.Fields(line) {
		for _, name := range names {
			if ownedBy(token, name) {
				return true
			}
		}
	}
	return false
}

func (j *vppJournal) apply(change vppChange) {
	if j.skips(change.command, true) {
		return
	}
	tokens := strings.Fields(change.command)

	if len(change.peer) == 2 {
		for index := len(j.lines) - 1; index >= 0; index-- {
			entry := strings.Fields(j.lines[index])
			if len(entry) > 4 && strings.Join(entry[:3], " ") == "wireguard peer add" && hasToken(entry, change.peer[0]) && hasToken(entry, change.peer[1]) {
				j.without(map[int]bool{index: true})
				return
			}
		}
		return
	}

	if len(change.deleted) > 0 {
		j.removeInterfaces(change)
		return
	}

	if removal, destructive := vppRemoval(tokens); removal {
		base := vppBase(tokens)
		matches := map[int]bool{}
		for index, line := range j.lines {
			entry := strings.Fields(line)
			if entryRemoval, _ := vppRemoval(entry); entryRemoval {
				continue
			}
			entryBase := vppBase(entry)
			if tokensEqual(entryBase, base) || destructive && scopedPrefix(entryBase, base) {
				matches[index] = true
			}
		}
		switch {
		case len(matches) > 0 && j.removable(matches):
			j.without(matches)
		case len(matches) > 0 || !destructive:
			j.appendCommand(change.command)
		}
		return
	}

	if len(change.created) == 0 {
		for _, line := range j.lines {
			if line == change.command {
				return
			}
		}
	}
	j.appendCommand(change.command)
}

func (j *vppJournal) removeInterfaces(change vppChange) {
	related := map[int]bool{}
	var owners []string
	for index, line := range j.lines {
		if name := vppPinnedName(line); name != "" {
			for _, deleted := range change.deleted {
				if ownedBy(deleted, name) {
					related[index] = true
					owners = append(owners, name)
					break
				}
			}
		}
		if mentionsAny(line, change.deleted) {
			related[index] = true
		}
	}
	if len(related) == 0 {
		return
	}

	for _, deleted := range change.deleted {
		relevant := false
		for index := range related {
			if mentionsAny(j.lines[index], []string{deleted}) {
				relevant = true
			}
		}
		if relevant && !mentionsAny(deleted, owners) {
			j.appendCommand(change.command)
			return
		}
	}

	if !j.removable(related) {
		j.appendCommand(change.command)
		return
	}
	j.without(related)
}

func tailCommands() []string {
	return newVPPJournal(readTailJournal(), false).lines
}

func pendingVPPCommands() []string {
	if len(pendingVPPChanges) == 0 {
		return nil
	}
	journal := newVPPJournal(nil, false)
	var commands []string
	for _, change := range pendingVPPChanges {
		if !journal.skips(change.command, false) {
			commands = append(commands, change.command)
		}
	}
	return commands
}

func vppRestorePending() bool {
	_, err := os.Stat(vppRestoreMarker)
	return err == nil
}

func markVPPRestore() {
	pendingVPPChanges = nil
	if os.MkdirAll(filepath.Dir(vppRestoreMarker), 0755) == nil {
		os.WriteFile(vppRestoreMarker, nil, 0644)
	}
}

func saveTailCommands() ([]string, error) {
	journal := newVPPJournal(readTailJournal(), true)
	for _, change := range pendingVPPChanges {
		journal.apply(change)
	}
	if err := writeTailJournal(journal.lines); err != nil {
		return journal.notes, err
	}
	pendingVPPChanges = nil
	return journal.notes, nil
}

func tailRunningConfig() string {
	var output strings.Builder
	previous := ""
	for _, line := range tailCommands() {
		fields := strings.Fields(line)
		group := fields[0]
		if len(fields) > 1 {
			group += " " + fields[1]
		}
		if previous != "" && group != previous {
			output.WriteString("!\n")
		}
		previous = group
		output.WriteString(line + "\n")
	}
	if previous != "" {
		output.WriteString("!\n")
	}
	return output.String()
}

func vppcfgLoopbacks() []string {
	data, err := os.ReadFile(vppcfgDumpFile)
	if err != nil {
		return nil
	}
	var dump struct {
		Loopbacks map[string]interface{} `yaml:"loopbacks"`
	}
	if yaml.Unmarshal(data, &dump) != nil {
		return nil
	}
	var names []string
	for name := range dump.Loopbacks {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func raiseLoopbacks(changes []config.Change) {
	loopbacks := vppcfgLoopbacks()
	if len(loopbacks) == 0 {
		return
	}
	live := parseInterfaceCounters(vppctl("show", "interface"))
	for _, name := range loopbacks {
		if state, exists := live[name]; !exists || state.enabled {
			continue
		}
		vppctl("set", "interface", "state", name, "up")
		for _, change := range changes {
			if change.New == "set interface state "+name+" down" {
				fmt.Printf("note: %s stays up, vppcfg keeps every loopback up and brings it up at boot\n", name)
				fmt.Printf("      delete it with 'delete loopback interface intfc %s' to take it away\n", name)
			}
		}
	}
}
