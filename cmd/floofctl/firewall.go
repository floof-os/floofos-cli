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
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
	"github.com/floof-os/floofos-cli/internal/firewall"
	"github.com/floof-os/floofos-cli/internal/routing"
	"github.com/floof-os/floofos-cli/internal/security"
)

var (
	firewallStatementsFile = "/etc/floofctl/firewall.conf"
	nftRulesFile           = "/etc/nftables.d/floofos.nft"
	firewallBootFile       = "/etc/vpp/config/firewall.vpp"
	vppcfgDumpFile         = "/etc/vpp/dataplane.yaml"
	firewallRegenerate     = false
	nft                    = security.NFT
	kernelLog              = func(lines int) string {
		output, _ := exec.Command("journalctl", "-k", "-o", "short-iso", "--no-pager", "-n", strconv.Itoa(lines)).Output()
		return string(output)
	}

	aclHeaderPattern   = regexp.MustCompile(`^acl-index (\d+) count \d+ tag \{([^}]*)\}`)
	aclIndexPattern    = regexp.MustCompile(`^sw_if_index (\d+):`)
	aclListPattern     = regexp.MustCompile(`^\s*(input|output) acl\(s\): (.*)$`)
	nftCounterPattern  = regexp.MustCompile(`counter packets (\d+) bytes (\d+).*comment "([^"]+)"`)
	firewallLogPattern = regexp.MustCompile(`^(\S+) \S+ kernel: (?:\[[^\]]*\] )?floofos-(drop|term (\d+)): (.*)$`)
)

func readFirewallStatements() []string {
	data, err := os.ReadFile(firewallStatementsFile)
	if err != nil {
		return nil
	}
	var statements []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			statements = append(statements, line)
		}
	}
	return statements
}

func firewallRunningConfig() string {
	statements := firewall.Order(readFirewallStatements())
	if len(statements) == 0 {
		return ""
	}
	return strings.Join(statements, "\n") + "\n!\n"
}

func firewallExisting() []string {
	if configSession.Open() {
		return configSession.Candidate()
	}
	return readFirewallStatements()
}

func statementNumber(tokens []string, fallback int) int {
	if number, err := strconv.Atoi(tokens[len(tokens)-1]); err == nil {
		return number
	}
	return fallback
}

func firewallSystem(statements []string) firewall.System {
	system := firewall.System{
		SSHPort:         22,
		SSHRateLimit:    security.DefaultSSHRateLimit,
		TelnetRateLimit: security.DefaultTelnetRateLimit,
	}
	telnet, telnetPort := false, security.DefaultTelnetPort

	for _, statement := range statements {
		tokens := config.Tokenize(statement)
		if len(tokens) < 3 || tokens[0] != "set" || tokens[1] != "service" {
			continue
		}
		key := strings.Join(tokens[2:min(len(tokens), 4)], " ")
		switch {
		case key == "ssh port" && len(tokens) == 5:
			system.SSHPort = statementNumber(tokens, system.SSHPort)
		case key == "ssh rate-limit" && len(tokens) == 5:
			system.SSHRateLimit = statementNumber(tokens, system.SSHRateLimit)
		case key == "telnet" && len(tokens) == 3:
			telnet = true
		case key == "telnet port" && len(tokens) == 5:
			telnetPort = statementNumber(tokens, telnetPort)
		case key == "telnet rate-limit" && len(tokens) == 5:
			system.TelnetRateLimit = statementNumber(tokens, system.TelnetRateLimit)
		case key == "snmp community":
			system.SNMP = true
		}
	}
	if telnet {
		system.TelnetPort = telnetPort
	}

	built, _ := routing.Build(routingSubset(statements), "")
	system.BGPNeighbors = built.BGPNeighbors()
	system.BFD = built.NeedsBFD()
	system.OSPF.Interfaces, system.OSPF.Enabled = built.OSPFInterfaces("ospf")
	system.OSPFv3.Interfaces, system.OSPFv3.Enabled = built.OSPFInterfaces("ospfv3")
	return system
}

type aclState struct {
	tags   map[string]int
	all    map[int]string
	input  map[string][]int
	output map[string][]int
}

func vppInterfaceIndexes() map[string]string {
	names := map[string]string{}
	for _, line := range strings.Split(vppctl("show", "interface"), "\n") {
		fields := strings.Fields(line)
		if strings.HasPrefix(line, " ") || len(fields) < 3 {
			continue
		}
		if _, err := strconv.Atoi(fields[1]); err == nil {
			names[fields[1]] = fields[0]
		}
	}
	return names
}

func readACLState() aclState {
	state := aclState{tags: map[string]int{}, all: map[int]string{}, input: map[string][]int{}, output: map[string][]int{}}

	for _, line := range strings.Split(vppctl("show", "acl-plugin", "acl"), "\n") {
		if match := aclHeaderPattern.FindStringSubmatch(line); match != nil {
			index, _ := strconv.Atoi(match[1])
			state.all[index] = match[2]
			if _, seen := state.tags[match[2]]; !seen {
				state.tags[match[2]] = index
			}
		}
	}

	names := vppInterfaceIndexes()
	current := ""
	for _, line := range strings.Split(vppctl("show", "acl-plugin", "interface"), "\n") {
		if match := aclIndexPattern.FindStringSubmatch(line); match != nil {
			current = names[match[1]]
			continue
		}
		match := aclListPattern.FindStringSubmatch(line)
		if match == nil || current == "" {
			continue
		}
		for _, field := range strings.Split(match[2], ",") {
			if index, err := strconv.Atoi(strings.TrimSpace(field)); err == nil {
				if match[1] == "input" {
					state.input[current] = append(state.input[current], index)
				} else {
					state.output[current] = append(state.output[current], index)
				}
			}
		}
	}
	return state
}

func appliedACLRules() map[string]string {
	applied := map[string]string{}
	for _, line := range strings.Split(fileContent(firewallBootFile), "\n") {
		rules, found := strings.CutPrefix(line, "set acl-plugin acl ")
		if !found {
			continue
		}
		if position := strings.LastIndex(rules, " tag "); position >= 0 {
			applied[rules[position+len(" tag "):]] = rules[:position]
		}
	}
	return applied
}

func vppFailed(output string) bool {
	return vppOutputIsError(output) || strings.Contains(output, "returned") || strings.Contains(output, "failed") ||
		strings.Contains(output, "clib_socket_init")
}

func runVPP(command string) error {
	if output := vppctl(strings.Fields(command)...); vppFailed(output) {
		return fmt.Errorf("%s: %s", command, strings.TrimSpace(output))
	}
	return nil
}

func applyFilters(built *firewall.Config) error {
	state := readACLState()
	applied := appliedACLRules()

	created := false
	for _, name := range built.FilterNames() {
		tag := firewall.Tag(name)
		index, exists := state.tags[tag]
		if exists && !firewallRegenerate && applied[tag] == strings.Join(built.ACLRules(name), " , ") {
			continue
		}
		if !exists {
			index, created = -1, true
		}
		if err := runVPP(built.ACLCommand(name, index)); err != nil {
			return fmt.Errorf("filter %s: %v", name, err)
		}
	}
	if created {
		fresh := readACLState()
		state.tags, state.all = fresh.tags, fresh.all
	}

	managed := map[int]string{}
	var managedIndexes []int
	for index, tag := range state.all {
		if name, found := strings.CutPrefix(tag, firewall.TagPrefix); found {
			managed[index] = name
			managedIndexes = append(managedIndexes, index)
		}
	}
	sort.Ints(managedIndexes)

	interfaces := map[string]bool{}
	for _, names := range []map[string][]int{state.input, state.output} {
		for name := range names {
			interfaces[name] = true
		}
	}
	for _, name := range built.InterfaceNames() {
		interfaces[name] = true
	}
	var sortedInterfaces []string
	for name := range interfaces {
		sortedInterfaces = append(sortedInterfaces, name)
	}
	sort.Strings(sortedInterfaces)

	for _, interfaceName := range sortedInterfaces {
		binding := built.Interfaces[interfaceName]
		for _, direction := range []string{"input", "output"} {
			wanted := -1
			if binding != nil {
				filter := binding.Input
				if direction == "output" {
					filter = binding.Output
				}
				if index, found := state.tags[firewall.Tag(filter)]; found && filter != "" {
					wanted = index
				}
			}

			current := state.input[interfaceName]
			if direction == "output" {
				current = state.output[interfaceName]
			}
			bound := false
			for _, index := range current {
				if index == wanted {
					bound = true
					continue
				}
				if _, isManaged := managed[index]; isManaged {
					if err := runVPP(fmt.Sprintf("set acl-plugin interface %s %s acl %d del", interfaceName, direction, index)); err != nil {
						return err
					}
				}
			}
			if wanted >= 0 && !bound {
				if err := runVPP(fmt.Sprintf("set acl-plugin interface %s %s acl %d", interfaceName, direction, wanted)); err != nil {
					return err
				}
			}
		}
	}

	for _, index := range managedIndexes {
		name := managed[index]
		if built.Filters[name] == nil || state.tags[firewall.Tag(name)] != index {
			if err := runVPP(fmt.Sprintf("delete acl-plugin acl index %d", index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func firewallLoaded() bool {
	_, err := nft("list", "table", "inet", "floofos")
	return err == nil
}

func checkRuleset(ruleset string) error {
	staged := nftRulesFile + ".check"
	if err := writeFileAtomic(staged, ruleset); err != nil {
		return err
	}
	defer os.Remove(staged)
	if output, err := nft("-c", "-f", staged); err != nil {
		return fmt.Errorf("nftables rejected the control plane rules: %s", strings.TrimSpace(string(output)))
	}
	return nil
}

func loadRuleset(ruleset string) error {
	if err := checkRuleset(ruleset); err != nil {
		return err
	}
	staged := nftRulesFile + ".staged"
	if err := writeFileAtomic(staged, ruleset); err != nil {
		return err
	}
	if output, err := nft("-f", staged); err != nil {
		os.Remove(staged)
		return fmt.Errorf("loading the control plane rules failed: %s", strings.TrimSpace(string(output)))
	}
	if err := os.Rename(staged, nftRulesFile); err != nil {
		return err
	}
	exec.Command("systemctl", "enable", "nftables-dataplane.service").Run()
	return nil
}

func planFirewall(statements []string, final bool) (*firewall.Config, *firewall.Report) {
	report := &firewall.Report{}
	built, errors := firewall.Build(statements)
	for _, err := range errors {
		report.Errors = append(report.Errors, err.Error())
	}
	if len(errors) > 0 {
		return built, report
	}

	checked := built.Check()
	report.Errors = append(report.Errors, checked.Errors...)
	report.Warnings = append(report.Warnings, checked.Warnings...)

	present := map[string]bool{}
	for name := range parseInterfaceCounters(vppctl("show", "interface")) {
		present[name] = true
	}
	for _, name := range built.InterfaceNames() {
		if present[name] {
			continue
		}
		message := fmt.Sprintf("firewall interface %s: no such VPP interface", name)
		if final {
			report.Errors = append(report.Errors, message)
		} else {
			report.Warnings = append(report.Warnings, message+" yet")
		}
	}
	return built, report
}

func newBindings(statements []string) []string {
	active := map[string]bool{}
	for _, statement := range configSession.Active() {
		active[statement] = true
	}
	var added []string
	for _, statement := range statements {
		tokens := config.Tokenize(statement)
		if len(tokens) == 6 && tokens[1] == "firewall" && tokens[2] == "interface" && tokens[4] == "input" && !active[statement] {
			added = append(added, tokens[3])
		}
	}
	return added
}

func checkFirewall(statements []string) bool {
	built, report := planFirewall(statements, false)
	for _, message := range report.Warnings {
		fmt.Printf("warning: %s\n", message)
	}
	for _, name := range newBindings(statements) {
		fmt.Printf("warning: firewall interface %s input also filters traffic to this router, accept BGP, SSH, OSPF, BFD and ICMP from the neighbors on %s\n", name, name)
	}
	for _, message := range report.Errors {
		fmt.Printf("error: %s\n", message)
	}
	if len(report.Errors) > 0 {
		return false
	}

	if err := checkRuleset(built.RenderNFT(firewallSystem(statements))); err != nil {
		fmt.Printf("error: %v\n", err)
		return false
	}
	return true
}

func applyFirewall(statements []string) bool {
	built, report := planFirewall(statements, true)
	for _, message := range report.Errors {
		fmt.Printf("error: %s\n", message)
	}
	if len(report.Errors) > 0 {
		return false
	}

	ruleset := built.RenderNFT(firewallSystem(statements))
	if firewallRegenerate || ruleset != fileContent(nftRulesFile) || !firewallLoaded() {
		if err := loadRuleset(ruleset); err != nil {
			fmt.Printf("error: %v\n", err)
			return false
		}
	}

	if err := applyFilters(built); err != nil {
		fmt.Printf("error: %v\n", err)
		return false
	}

	ordered := firewall.Order(statements)
	content := ""
	if len(ordered) > 0 {
		content = "# Managed by floofctl, change it with set/delete in configuration mode\n" + strings.Join(ordered, "\n") + "\n"
	}
	for _, file := range []struct{ path, content string }{
		{firewallStatementsFile, content},
		{firewallBootFile, built.BootScript()},
	} {
		if err := writeOrRemove(file.path, file.content); err != nil {
			fmt.Printf("error: cannot write %s: %v\n", file.path, err)
			return false
		}
	}

	firewallRegenerate = false
	return true
}

func stripVppcfgACLs() error {
	data, err := os.ReadFile(vppcfgDumpFile)
	if err != nil {
		return err
	}

	var kept []string
	skipping, changed := false, false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "acls:") {
			skipping, changed = true, true
			continue
		}
		if skipping && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "-")) {
			continue
		}
		skipping = false
		kept = append(kept, line)
	}
	if !changed {
		return nil
	}
	return os.WriteFile(vppcfgDumpFile, []byte(strings.Join(kept, "\n")), 0644)
}

type firewallCounter struct {
	packets, bytes uint64
}

func firewallCounters() map[string]firewallCounter {
	counters := map[string]firewallCounter{}
	output, err := nft("list", "table", "inet", "floofos")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(output), "\n") {
		match := nftCounterPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		packets, _ := strconv.ParseUint(match[1], 10, 64)
		bytes, _ := strconv.ParseUint(match[2], 10, 64)
		counter := counters[match[3]]
		counters[match[3]] = firewallCounter{counter.packets + packets, counter.bytes + bytes}
	}
	return counters
}

func counterCells(counters map[string]firewallCounter, comment string) []string {
	if counters == nil {
		return []string{"-", "-"}
	}
	counter := counters[comment]
	return []string{strconv.FormatUint(counter.packets, 10), strconv.FormatUint(counter.bytes, 10)}
}

func runningFirewall() (*firewall.Config, []string) {
	statements := renderRunningConfig()
	built, _ := firewall.Build(statements)
	return built, statements
}

func showFirewallControlPlane() {
	built, statements := runningFirewall()
	counters := firewallCounters()

	management := "every source"
	if len(built.ControlPlane.ManagementSource) > 0 {
		management = strings.Join(built.ControlPlane.ManagementSource, ", ")
	}
	defaultAction := built.ControlPlane.DefaultAction
	if defaultAction == "discard" && built.ControlPlane.Log {
		defaultAction += " (logged)"
	}

	var out strings.Builder
	if counters == nil {
		out.WriteString("warning: the control plane rules are not loaded\n")
	}
	out.WriteString(fmt.Sprintf("Default action: %s\nManagement source: %s\n\n", defaultAction, management))

	rows := [][]string{{"Term", "Match", "Action", "Packets", "Bytes"}}
	for _, term := range built.ControlPlane.Terms {
		rows = append(rows, append([]string{strconv.Itoa(term.Sequence), built.Match(term), term.Action},
			counterCells(counters, fmt.Sprintf("term %d", term.Sequence))...))
	}
	seen := map[string]bool{}
	for _, rule := range built.SystemRules(firewallSystem(statements)) {
		if seen[rule.Name] {
			continue
		}
		seen[rule.Name] = true
		rows = append(rows, append([]string{"system", rule.Name + " " + rule.Description, "accept"}, counterCells(counters, "system "+rule.Name)...))
	}
	rows = append(rows, append([]string{"banned", "login protection", "discard"}, counterCells(counters, "login protection")...))
	rows = append(rows, append([]string{"default", "everything else", built.ControlPlane.DefaultAction}, counterCells(counters, "default-action")...))

	out.WriteString(formatColumns(rows))
	printWithPager(out.String())
}

func filterBindingText(built *firewall.Config, name string) string {
	if used := built.FilterInterfaces(name); len(used) > 0 {
		return strings.Join(used, ", ")
	}
	return "-"
}

func showFirewallFilters(args []string) {
	built, _ := runningFirewall()
	names := built.FilterNames()
	if len(args) == 1 {
		if built.Filters[args[0]] == nil {
			fmt.Printf("error: filter %s is not configured\n", args[0])
			return
		}
		names = []string{args[0]}
	}
	if len(names) == 0 {
		fmt.Println("No filters configured")
		return
	}

	state := readACLState()
	var out strings.Builder
	for position, name := range names {
		filter := built.Filters[name]
		loaded := "not loaded in VPP"
		if index, found := state.tags[firewall.Tag(name)]; found {
			loaded = fmt.Sprintf("acl-index %d, %d VPP rules", index, len(built.ACLRules(name)))
		}
		if position > 0 {
			out.WriteString("\n")
		}
		binding := "not applied to any interface"
		if used := filterBindingText(built, name); used != "-" {
			binding = "applied to " + used
		}
		out.WriteString(fmt.Sprintf("Filter %s, %s, %s\n", name, binding, loaded))
		if filter.Description != "" {
			out.WriteString("Description: " + filter.Description + "\n")
		}

		rows := [][]string{{"Term", "Match", "Action"}}
		for _, term := range filter.Terms {
			rows = append(rows, []string{strconv.Itoa(term.Sequence), built.Match(term), term.Action})
		}
		rows = append(rows, []string{"system", "icmpv6 type 133-136 (neighbor discovery)", "accept"})
		rows = append(rows, []string{"default", "everything else", filter.DefaultAction})
		out.WriteString(formatColumns(rows))
	}
	printWithPager(out.String())
}

func showFirewallInterfaces(args []string) {
	built, _ := runningFirewall()
	state := readACLState()

	names := map[int]string{}
	for index, tag := range state.all {
		if name, found := strings.CutPrefix(tag, firewall.TagPrefix); found {
			names[index] = name
		} else {
			names[index] = fmt.Sprintf("acl %d (not managed by FloofOS)", index)
		}
	}
	describe := func(indexes []int, configured string) string {
		var parts []string
		for _, index := range indexes {
			if name, known := names[index]; known {
				parts = append(parts, name)
			} else {
				parts = append(parts, fmt.Sprintf("acl %d", index))
			}
		}
		if len(parts) == 0 && configured != "" {
			return configured + " (not applied)"
		}
		if len(parts) == 0 {
			return "-"
		}
		return strings.Join(parts, ", ")
	}

	interfaces := map[string]bool{}
	for _, name := range built.InterfaceNames() {
		interfaces[name] = true
	}
	for _, list := range []map[string][]int{state.input, state.output} {
		for name := range list {
			interfaces[name] = true
		}
	}
	var sorted []string
	for name := range interfaces {
		if len(args) == 0 || args[0] == name {
			sorted = append(sorted, name)
		}
	}
	sort.Strings(sorted)
	if len(sorted) == 0 {
		fmt.Println("No filters applied")
		return
	}

	rows := [][]string{{"Interface", "Input", "Output"}}
	for _, name := range sorted {
		binding := built.Interfaces[name]
		if binding == nil {
			binding = &firewall.Binding{}
		}
		rows = append(rows, []string{name, describe(state.input[name], binding.Input), describe(state.output[name], binding.Output)})
	}
	printWithPager(formatColumns(rows))
}

func compactAddress(value string) string {
	if address, err := netip.ParseAddr(value); err == nil {
		return address.String()
	}
	return value
}

func logField(message, key string) string {
	for _, field := range strings.Fields(message) {
		if value, found := strings.CutPrefix(field, key+"="); found {
			return value
		}
	}
	return ""
}

func firewallLogRows(output string, last int) [][]string {
	var entries [][]string
	for _, line := range strings.Split(output, "\n") {
		match := firewallLogPattern.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		stamp := strings.Replace(match[1], "T", " ", 1)
		if len(stamp) >= 19 {
			stamp = stamp[:19]
		}
		reason := "default-action"
		if match[3] != "" {
			reason = "term " + match[3]
		}
		message := match[4]
		port := logField(message, "DPT")
		if logField(message, "PROTO") == "ICMP" || logField(message, "PROTO") == "ICMPv6" {
			port = "type " + logField(message, "TYPE")
		}
		entries = append(entries, []string{stamp, valueOrDash(logField(message, "IN")), compactAddress(logField(message, "SRC")), compactAddress(logField(message, "DST")),
			valueOrDash(logField(message, "PROTO")), valueOrDash(port), reason})
	}
	if len(entries) > last {
		entries = entries[len(entries)-last:]
	}
	return entries
}

func showFirewallLog(args []string) {
	last := 50
	if len(args) == 2 && args[0] == "last" {
		number, err := strconv.Atoi(args[1])
		if err != nil || number < 1 {
			fmt.Printf("error: invalid number `%s'\n", args[1])
			return
		}
		last = number
	} else if len(args) > 0 {
		fmt.Printf("unknown input `%s?'\n", args[0])
		return
	}

	entries := firewallLogRows(kernelLog(20*last+500), last)
	if len(entries) == 0 {
		fmt.Println("No firewall log entries")
		return
	}
	rows := append([][]string{{"Time", "Interface", "Source", "Destination", "Protocol", "Port", "Reason"}}, entries...)
	printWithPager(formatColumns(rows))
}

func showFirewallSummary() {
	built, statements := runningFirewall()
	counters := firewallCounters()

	management := "every source"
	if len(built.ControlPlane.ManagementSource) > 0 {
		management = strings.Join(built.ControlPlane.ManagementSource, ", ")
	}
	state := "loaded"
	if counters == nil {
		state = "not loaded"
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("%-19s %s, default-action %s\n", "Control plane:", state, built.ControlPlane.DefaultAction))
	out.WriteString(fmt.Sprintf("%-19s %s\n", "Management source:", management))
	systemRules := map[string]bool{}
	for _, rule := range built.SystemRules(firewallSystem(statements)) {
		systemRules[rule.Name] = true
	}
	terms := len(built.ControlPlane.Terms)
	out.WriteString(fmt.Sprintf("%-19s %d %s, %d system rules\n", "Rules:", terms, plural(terms, "term", "terms"), len(systemRules)))
	if counters != nil {
		out.WriteString(fmt.Sprintf("%-19s %d packets by the default action, %d by login protection\n", "Dropped:",
			counters["default-action"].packets, counters["login protection"].packets))
	}

	if names := built.FilterNames(); len(names) > 0 {
		out.WriteString("\n")
		rows := [][]string{{"Filter", "Terms", "Default", "Applied to"}}
		for _, name := range names {
			filter := built.Filters[name]
			rows = append(rows, []string{name, strconv.Itoa(len(filter.Terms)), filter.DefaultAction, filterBindingText(built, name)})
		}
		out.WriteString(formatColumns(rows))
	}
	printWithPager(out.String())
}

func showFirewall(args []string) {
	switch {
	case len(args) == 0:
		showFirewallSummary()
	case args[0] == "control-plane" && len(args) == 1:
		showFirewallControlPlane()
	case args[0] == "filter" && len(args) <= 2:
		showFirewallFilters(args[1:])
	case args[0] == "interface" && len(args) <= 2:
		showFirewallInterfaces(args[1:])
	case args[0] == "log":
		showFirewallLog(args[1:])
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func showFirewallHelp(args []string) {
	built, _ := firewall.Build(firewallExisting())
	switch {
	case len(args) == 0:
		helpRow("<cr>", "Control plane protection and filters")
		helpRow("control-plane", "Terms and system rules with counters")
		helpRow("filter", "Terms of the filters and where they are applied")
		helpRow("interface", "Filters applied to the interfaces")
		helpRow("log", "Packets dropped or logged by the control plane")
	case len(args) == 1 && args[0] == "control-plane":
		helpRow("<cr>", "Execute command")
	case len(args) == 1 && args[0] == "filter":
		helpRow("<cr>", "Every filter")
		for _, name := range built.FilterNames() {
			helpRow(name, "Filter")
		}
	case len(args) == 1 && args[0] == "interface":
		helpRow("<cr>", "Every interface with a filter")
		for _, name := range built.InterfaceNames() {
			helpRow(name, "Interface")
		}
	case len(args) == 1 && args[0] == "log":
		helpRow("<cr>", "The last 50 entries")
		helpRow("last", "The last N entries")
	case len(args) == 2 && args[0] == "log" && args[1] == "last":
		helpRow("<1-10000>", "Number of entries")
	case len(args) == 2 && (args[0] == "filter" || args[0] == "interface"), len(args) == 3 && args[0] == "log" && args[1] == "last":
		helpRow("<cr>", "Execute command")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}
