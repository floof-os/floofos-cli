/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package security

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	nftablesConfigDir        = "/etc/nftables.d"
	floofosRulesFile         = "/etc/nftables.d/floofos.nft"
	firewallSettingsFile     = "/etc/floofctl/firewall.json"
	nftablesDataplaneService = "nftables-dataplane.service"
	dataplaneNamespace       = "dataplane"
	defaultSSHRateLimit      = 5
)

type FirewallRule struct {
	Name       string
	Protocol   string
	Port       string
	SrcAddress string
	Action     string
	Chain      string
}

type FirewallCounter struct {
	Name    string
	Chain   string
	Packets uint64
	Bytes   uint64
}

type firewallSettings struct {
	SSHRateLimit int `json:"ssh_rate_limit"`
}

var (
	counterPattern = regexp.MustCompile(`counter packets (\d+) bytes (\d+)`)
	commentPattern = regexp.MustCompile(`comment "([^"]+)"`)
	chainPattern   = regexp.MustCompile(`^chain ([a-zA-Z0-9_-]+) \{`)
	handlePattern  = regexp.MustCompile(`# handle (\d+)`)
	srcPattern     = regexp.MustCompile(`ip6? saddr ([0-9a-fA-F:./]+)`)
)

func DataplaneNamespaceReady() bool {
	for _, base := range []string{"/var/run/netns/", "/run/netns/"} {
		if _, err := os.Stat(base + dataplaneNamespace); err == nil {
			return true
		}
	}
	return false
}

func nftCommand(args ...string) *exec.Cmd {
	if DataplaneNamespaceReady() {
		return exec.Command("ip", append([]string{"netns", "exec", dataplaneNamespace, "nft"}, args...)...)
	}
	return exec.Command("nft", args...)
}

func FirewallTableExists() bool {
	return nftCommand("list", "table", "inet", "floofos").Run() == nil
}

func readFirewallSettings() firewallSettings {
	settings := firewallSettings{SSHRateLimit: defaultSSHRateLimit}

	data, err := os.ReadFile(firewallSettingsFile)
	if err != nil {
		return settings
	}

	var stored firewallSettings
	if err := json.Unmarshal(data, &stored); err != nil {
		return settings
	}

	if stored.SSHRateLimit > 0 {
		settings.SSHRateLimit = stored.SSHRateLimit
	}

	return settings
}

func writeFirewallSettings(settings firewallSettings) error {
	if err := os.MkdirAll(filepath.Dir(firewallSettingsFile), 0755); err != nil {
		return fmt.Errorf("failed to create config dir: %w", err)
	}

	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode settings: %w", err)
	}

	return os.WriteFile(firewallSettingsFile, data, 0644)
}

func GetSSHRateLimit() int {
	return readFirewallSettings().SSHRateLimit
}

func managementPort() int {
	port, err := GetSSHPort()
	if err != nil || port <= 0 {
		return 22
	}
	return port
}

func neighborChainRules() []string {
	return []string{
		`meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect } counter accept comment "system-ndp"`,
		`meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } counter accept comment "system-icmpv6-error"`,
		`meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 10/second counter accept comment "system-icmpv6-echo"`,
		`meta l4proto icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } counter accept comment "system-icmp-error"`,
		`meta l4proto icmp icmp type echo-request limit rate 10/second counter accept comment "system-icmp-echo"`,
	}
}

func systemChainRules() []string {
	return []string{
		fmt.Sprintf(`tcp dport %d ct state new limit rate %d/minute counter accept comment "system-ssh"`, managementPort(), readFirewallSettings().SSHRateLimit),
		`tcp dport 179 counter accept comment "system-bgp"`,
		`tcp sport 179 counter accept comment "system-bgp-out"`,
		`udp dport 3784-3785 counter accept comment "system-bfd"`,
		`udp sport 3784-3785 counter accept comment "system-bfd-out"`,
		`udp dport 4784 counter accept comment "system-bfd-multihop"`,
		`udp sport 4784 counter accept comment "system-bfd-multihop-out"`,
		`udp dport 161 counter accept comment "system-snmp"`,
	}
}

func baseRuleset() string {
	var builder strings.Builder

	builder.WriteString("#!/usr/sbin/nft -f\n\n")
	builder.WriteString("table inet floofos\n")
	builder.WriteString("delete table inet floofos\n\n")
	builder.WriteString("table inet floofos {\n")
	builder.WriteString("\tset blacklist4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n\n")
	builder.WriteString("\tset blacklist6 {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}\n\n")

	builder.WriteString("\tchain neighbor {\n")
	for _, rule := range neighborChainRules() {
		builder.WriteString("\t\t" + rule + "\n")
	}
	builder.WriteString("\t}\n\n")

	builder.WriteString("\tchain system {\n")
	for _, rule := range systemChainRules() {
		builder.WriteString("\t\t" + rule + "\n")
	}
	builder.WriteString("\t}\n\n")

	builder.WriteString("\tchain custom {\n\t}\n\n")

	builder.WriteString("\tchain input {\n")
	builder.WriteString("\t\ttype filter hook input priority 0; policy drop;\n\n")
	builder.WriteString("\t\tiif \"lo\" accept\n")
	builder.WriteString("\t\tip saddr @blacklist4 counter drop comment \"system-blacklist\"\n")
	builder.WriteString("\t\tip6 saddr @blacklist6 counter drop comment \"system-blacklist6\"\n")
	builder.WriteString("\t\tct state established,related accept\n")
	builder.WriteString("\t\tct state invalid counter drop\n")
	builder.WriteString("\t\tjump neighbor\n")
	builder.WriteString("\t\tjump system\n")
	builder.WriteString("\t\tjump custom\n")
	builder.WriteString("\t\tcounter log prefix \"floofos-drop: \" level info drop\n")
	builder.WriteString("\t}\n\n")

	builder.WriteString("\tchain forward {\n\t\ttype filter hook forward priority 0; policy accept;\n\t}\n\n")
	builder.WriteString("\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n\t}\n")
	builder.WriteString("}\n")

	return builder.String()
}

func applyRuleset(content string) error {
	if err := os.MkdirAll(nftablesConfigDir, 0755); err != nil {
		return fmt.Errorf("failed to create nftables config dir: %w", err)
	}

	staged := floofosRulesFile + ".staged"
	if err := os.WriteFile(staged, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write ruleset: %w", err)
	}

	if output, err := nftCommand("-c", "-f", staged).CombinedOutput(); err != nil {
		os.Remove(staged)
		return fmt.Errorf("ruleset rejected by nftables: %w\nOutput: %s", err, output)
	}

	if output, err := nftCommand("-f", staged).CombinedOutput(); err != nil {
		os.Remove(staged)
		return fmt.Errorf("failed to load firewall rules: %w\nOutput: %s", err, output)
	}

	return os.Rename(staged, floofosRulesFile)
}

func existingCustomRules() []string {
	output, err := nftCommand("list", "table", "inet", "floofos").CombinedOutput()
	if err != nil {
		return nil
	}

	return parseCustomRuleBodies(string(output))
}

func parseCustomRuleBodies(rulesetStr string) []string {
	var rules []string

	for _, line := range strings.Split(rulesetStr, "\n") {
		line = strings.TrimSpace(line)

		matches := commentPattern.FindStringSubmatch(line)
		if len(matches) < 2 || strings.HasPrefix(matches[1], "system-") {
			continue
		}

		rules = append(rules, handlePattern.ReplaceAllString(line, ""))
	}

	return rules
}

func rulesetIsCurrent() bool {
	output, err := nftCommand("list", "table", "inet", "floofos").CombinedOutput()
	if err != nil {
		return false
	}

	ruleset := string(output)
	return strings.Contains(ruleset, "chain custom") &&
		strings.Contains(ruleset, "chain system") &&
		strings.Contains(ruleset, "system-ndp")
}

func EnableFirewall() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nftables not installed: %w", err)
	}

	if !DataplaneNamespaceReady() {
		fmt.Println("Warning: dataplane namespace not found, rules apply to the default namespace")
	}

	if !rulesetIsCurrent() {
		preserved := existingCustomRules()

		if err := applyRuleset(baseRuleset()); err != nil {
			return err
		}

		for _, rule := range preserved {
			if output, err := nftCommand("add", "rule", "inet", "floofos", "custom", rule).CombinedOutput(); err != nil {
				fmt.Printf("Warning: Could not carry over rule %q: %s\n", rule, strings.TrimSpace(string(output)))
				continue
			}
			fmt.Printf("Carried over custom rule: %s\n", rule)
		}

		if len(preserved) > 0 {
			if err := saveRuleset(); err != nil {
				return err
			}
		}
	}

	exec.Command("systemctl", "unmask", nftablesDataplaneService).Run()

	enableCmd := exec.Command("systemctl", "enable", nftablesDataplaneService)
	if output, err := enableCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to enable nftables: %w\nOutput: %s", err, output)
	}

	startCmd := exec.Command("systemctl", "start", nftablesDataplaneService)
	if output, err := startCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to start nftables: %w\nOutput: %s", err, output)
	}

	return nil
}

func DisableFirewall() error {
	nftCommand("delete", "table", "inet", "floofos").Run()

	stopCmd := exec.Command("systemctl", "stop", nftablesDataplaneService)
	if output, err := stopCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to stop nftables: %w\nOutput: %s", err, output)
	}

	disableCmd := exec.Command("systemctl", "disable", nftablesDataplaneService)
	if output, err := disableCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to disable nftables: %w\nOutput: %s", err, output)
	}

	return nil
}

func GetFirewallStatus() (string, error) {
	var output strings.Builder

	cmd := exec.Command("systemctl", "is-active", nftablesDataplaneService)
	serviceOutput, err := cmd.CombinedOutput()

	status := strings.TrimSpace(string(serviceOutput))
	if err != nil {
		if status == "inactive" || status == "failed" {
			return "Firewall: disabled\n\nTo enable: set security firewall enable", nil
		}
		return "unknown", fmt.Errorf("failed to check status: %w", err)
	}

	rulesetOutput, err := nftCommand("list", "table", "inet", "floofos").CombinedOutput()
	if err != nil {
		return "Firewall: enabled\nError: Unable to list rules", nil
	}

	rules := parseFirewallRules(string(rulesetOutput))

	acceptCount := 0
	dropCount := 0
	for _, rule := range rules {
		if rule.Action == "accept" {
			acceptCount++
		} else {
			dropCount++
		}
	}

	lastModified := "unknown"
	if statInfo, statErr := os.Stat(floofosRulesFile); statErr == nil {
		lastModified = statInfo.ModTime().Format("2006-01-02 15:04:05")
	}

	output.WriteString("Firewall: enabled\n")
	output.WriteString(fmt.Sprintf("Namespace: %s\n", activeNamespace()))
	output.WriteString("Policy: input drop, forward accept, output accept\n")
	output.WriteString(fmt.Sprintf("Rules: %d active (%d accept, %d drop)\n", acceptCount+dropCount, acceptCount, dropCount))
	output.WriteString(fmt.Sprintf("SSH rate limit: %d connections/minute\n", GetSSHRateLimit()))
	output.WriteString(fmt.Sprintf("Last modified: %s\n", lastModified))

	if DataplaneNamespaceReady() {
		output.WriteString("Control plane: protected\n")
	} else {
		output.WriteString("Control plane: unprotected (dataplane namespace missing)\n")
	}

	return output.String(), nil
}

func activeNamespace() string {
	if DataplaneNamespaceReady() {
		return dataplaneNamespace
	}
	return "default"
}

func ListFirewallRules() (string, error) {
	output, err := nftCommand("list", "table", "inet", "floofos").CombinedOutput()
	if err != nil {
		return "Firewall is currently disabled\n\nTo enable: set security firewall enable", nil
	}

	rules := parseFirewallRules(string(output))
	if len(rules) == 0 {
		return "No rules configured", nil
	}

	var result strings.Builder
	result.WriteString(fmt.Sprintf("%-24s %-8s %-18s %-16s %-8s %s\n", "Name", "Protocol", "Source", "Dest Port", "Action", "Origin"))

	for _, rule := range rules {
		src := rule.SrcAddress
		if src == "" {
			src = "any"
		}
		result.WriteString(fmt.Sprintf("%-24s %-8s %-18s %-16s %-8s %s\n",
			rule.Name, rule.Protocol, src, rule.Port, rule.Action, rule.Chain))
	}

	return result.String(), nil
}

func GetFirewallCounters() (string, error) {
	output, err := nftCommand("list", "table", "inet", "floofos").CombinedOutput()
	if err != nil {
		return "Firewall is currently disabled\n\nTo enable: set security firewall enable", nil
	}

	counters := parseFirewallCounters(string(output))
	if len(counters) == 0 {
		return "No counters available", nil
	}

	var result strings.Builder
	result.WriteString(fmt.Sprintf("%-26s %-10s %14s %16s\n", "Rule", "Chain", "Packets", "Bytes"))

	for _, counter := range counters {
		result.WriteString(fmt.Sprintf("%-26s %-10s %14d %16d\n",
			counter.Name, counter.Chain, counter.Packets, counter.Bytes))
	}

	return result.String(), nil
}

func parseFirewallCounters(rulesetStr string) []FirewallCounter {
	var counters []FirewallCounter
	chain := ""

	for _, line := range strings.Split(rulesetStr, "\n") {
		line = strings.TrimSpace(line)

		if matches := chainPattern.FindStringSubmatch(line); len(matches) > 1 {
			chain = matches[1]
			continue
		}

		matches := counterPattern.FindStringSubmatch(line)
		if len(matches) < 3 {
			continue
		}

		name := "unnamed"
		switch {
		case commentPattern.MatchString(line):
			name = commentPattern.FindStringSubmatch(line)[1]
		case strings.Contains(line, "log prefix"):
			name = "default-drop"
		case strings.Contains(line, "ct state invalid"):
			name = "invalid-state"
		}

		packets, _ := strconv.ParseUint(matches[1], 10, 64)
		octets, _ := strconv.ParseUint(matches[2], 10, 64)

		counters = append(counters, FirewallCounter{
			Name:    name,
			Chain:   chain,
			Packets: packets,
			Bytes:   octets,
		})
	}

	return counters
}

func parseFirewallRules(rulesetStr string) []FirewallRule {
	var rules []FirewallRule
	chain := ""

	for _, line := range strings.Split(rulesetStr, "\n") {
		line = strings.TrimSpace(line)

		if matches := chainPattern.FindStringSubmatch(line); len(matches) > 1 {
			chain = matches[1]
			continue
		}

		if chain != "system" && chain != "custom" {
			continue
		}

		matches := commentPattern.FindStringSubmatch(line)
		if len(matches) < 2 {
			continue
		}

		rule := FirewallRule{
			Name:     matches[1],
			Protocol: "any",
			Port:     "any",
			Action:   "accept",
			Chain:    chain,
		}

		switch {
		case strings.Contains(line, "tcp dport"):
			rule.Protocol = "tcp"
			rule.Port = matchPort(line, `tcp dport ([\d-]+)`)
		case strings.Contains(line, "udp dport"):
			rule.Protocol = "udp"
			rule.Port = matchPort(line, `udp dport ([\d-]+)`)
		case strings.Contains(line, "tcp sport"):
			rule.Protocol = "tcp"
			rule.Port = matchPort(line, `tcp sport ([\d-]+)`) + " (src)"
		case strings.Contains(line, "udp sport"):
			rule.Protocol = "udp"
			rule.Port = matchPort(line, `udp sport ([\d-]+)`) + " (src)"
		case strings.Contains(line, "icmpv6 type"):
			rule.Protocol = "icmpv6"
		case strings.Contains(line, "icmp type"):
			rule.Protocol = "icmp"
		}

		if srcMatches := srcPattern.FindStringSubmatch(line); len(srcMatches) > 1 {
			rule.SrcAddress = srcMatches[1]
		}

		if strings.Contains(line, " drop") || strings.Contains(line, " reject") {
			rule.Action = "drop"
		}

		rules = append(rules, rule)
	}

	return rules
}

func matchPort(line, pattern string) string {
	if matches := regexp.MustCompile(pattern).FindStringSubmatch(line); len(matches) > 1 {
		return matches[1]
	}
	return "any"
}

func RuleBlocksManagement(protocol, port, srcAddress, action string) bool {
	if action != "drop" && action != "reject" {
		return false
	}

	switch srcAddress {
	case "", "any", "0.0.0.0/0", "::/0":
	default:
		return false
	}

	if protocol != "" && protocol != "tcp" {
		return false
	}

	return portRangeContains(port, managementPort())
}

func portRangeContains(spec string, target int) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "any" {
		return true
	}

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)

		if low, high, ok := strings.Cut(part, "-"); ok {
			start, errStart := strconv.Atoi(strings.TrimSpace(low))
			end, errEnd := strconv.Atoi(strings.TrimSpace(high))
			if errStart == nil && errEnd == nil && target >= start && target <= end {
				return true
			}
			continue
		}

		if value, err := strconv.Atoi(part); err == nil && value == target {
			return true
		}
	}

	return false
}

func SetSSHRateLimit(limit int) error {
	if limit < 1 || limit > 1000 {
		return fmt.Errorf("rate limit must be between 1 and 1000 connections per minute")
	}

	settings := readFirewallSettings()
	settings.SSHRateLimit = limit
	if err := writeFirewallSettings(settings); err != nil {
		return err
	}

	return RefreshSystemRules()
}

func RefreshSystemRules() error {
	if !FirewallTableExists() {
		return nil
	}

	if output, err := nftCommand("flush", "chain", "inet", "floofos", "system").CombinedOutput(); err != nil {
		return fmt.Errorf("failed to flush system chain: %w\nOutput: %s", err, output)
	}

	for _, rule := range systemChainRules() {
		if output, err := nftCommand("add", "rule", "inet", "floofos", "system", rule).CombinedOutput(); err != nil {
			return fmt.Errorf("failed to install system rule: %w\nOutput: %s", err, output)
		}
	}

	return saveRuleset()
}

func AddFirewallRule(name, protocol, port, srcAddress, action string) error {
	if name == "" {
		return fmt.Errorf("rule name cannot be empty")
	}

	if strings.HasPrefix(name, "system-") {
		return fmt.Errorf("rule names starting with 'system-' are reserved")
	}

	validProtocols := map[string]bool{"tcp": true, "udp": true}
	if protocol != "" && !validProtocols[protocol] {
		return fmt.Errorf("invalid protocol: %s (must be tcp or udp)", protocol)
	}

	validActions := map[string]bool{"accept": true, "drop": true}
	if !validActions[action] {
		return fmt.Errorf("invalid action: %s (must be accept or drop)", action)
	}

	if !FirewallTableExists() {
		return fmt.Errorf("firewall is not enabled (run: set security firewall enable)")
	}

	if err := DeleteFirewallRule(name); err == nil {
		fmt.Printf("Note: Replacing existing rule '%s'\n", name)
	}

	var rule string
	if srcAddress != "" && srcAddress != "0.0.0.0/0" {
		rule = fmt.Sprintf("ip saddr %s %s dport %s counter %s comment \"%s\"", srcAddress, protocol, port, action, name)
	} else {
		rule = fmt.Sprintf("%s dport %s counter %s comment \"%s\"", protocol, port, action, name)
	}

	if output, err := nftCommand("add", "rule", "inet", "floofos", "custom", rule).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to add rule: %w\nOutput: %s", err, output)
	}

	return saveRuleset()
}

func DeleteFirewallRule(name string) error {
	output, err := nftCommand("-a", "list", "chain", "inet", "floofos", "custom").CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to list rules: %w", err)
	}

	handle := ""
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.Contains(line, fmt.Sprintf("comment \"%s\"", name)) {
			continue
		}
		if matches := handlePattern.FindStringSubmatch(line); len(matches) > 1 {
			handle = matches[1]
			break
		}
	}

	if handle == "" {
		return fmt.Errorf("rule '%s' not found", name)
	}

	if output, err := nftCommand("delete", "rule", "inet", "floofos", "custom", "handle", handle).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to delete rule: %w\nOutput: %s", err, output)
	}

	return saveRuleset()
}

func saveRuleset() error {
	output, err := nftCommand("list", "table", "inet", "floofos").CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to list ruleset: %w\nOutput: %s", err, output)
	}

	var content strings.Builder
	content.WriteString("#!/usr/sbin/nft -f\n\n")
	content.WriteString("table inet floofos\n")
	content.WriteString("delete table inet floofos\n\n")
	content.Write(output)

	return os.WriteFile(floofosRulesFile, []byte(content.String()), 0644)
}
