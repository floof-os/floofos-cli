/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package snmp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	vppSnmpAgentService = "vpp-snmp-agent.service"
	snmpdService        = "snmpd-dataplane.service"
)

var (
	ConfigFile = "/etc/snmp/snmpd-dataplane.conf"

	systemctl = func(args ...string) error {
		output, err := exec.Command("systemctl", args...).CombinedOutput()
		if err != nil && strings.TrimSpace(string(output)) != "" {
			return fmt.Errorf("%s", strings.TrimSpace(string(output)))
		}
		return err
	}
	unitState = func(query, unit string) string {
		output, _ := exec.Command("systemctl", query, unit).Output()
		return strings.TrimSpace(string(output))
	}

	communityPattern = regexp.MustCompile(`^[A-Za-z0-9_.@%+=:-]{1,32}$`)
)

const defaultConfig = `sysServices    72
agentAddress udp:161,udp6:[::1]:161
master agentx
agentXSocket /var/run/agentx/master
sysObjectID 1.3.6.1.4.1.8072.3.2.10
disk /
load 10 10 10
`

type Settings struct {
	Community string
	Location  string
	Contact   string
}

func readConfig() string {
	data, err := os.ReadFile(ConfigFile)
	if err != nil {
		return defaultConfig
	}
	return string(data)
}

func directive(line, name string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	fields := strings.Fields(trimmed)
	if len(fields) == 0 || !strings.EqualFold(fields[0], name) {
		return "", false
	}
	return strings.TrimSpace(trimmed[len(fields[0]):]), true
}

func rewrite(content, name, replacement string) string {
	var lines []string
	written := false
	for _, line := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		if _, found := directive(line, name); found {
			if replacement != "" && !written {
				lines = append(lines, replacement)
				written = true
			}
			continue
		}
		lines = append(lines, line)
	}
	if replacement != "" && !written {
		lines = append(lines, replacement)
	}
	return strings.Join(lines, "\n") + "\n"
}

func Load() Settings {
	var settings Settings
	for _, line := range strings.Split(readConfig(), "\n") {
		if value, found := directive(line, "rocommunity"); found && settings.Community == "" {
			settings.Community = strings.Fields(value)[0]
		}
		if value, found := directive(line, "sysLocation"); found {
			settings.Location = value
		}
		if value, found := directive(line, "sysContact"); found {
			settings.Contact = value
		}
	}
	return settings
}

func Enabled() bool {
	return unitState("is-enabled", snmpdService) == "enabled" || Active()
}

func Active() bool {
	return unitState("is-active", snmpdService) == "active"
}

func save(content string) error {
	if err := os.MkdirAll(filepath.Dir(ConfigFile), 0755); err != nil {
		return err
	}
	return os.WriteFile(ConfigFile, []byte(content), 0644)
}

func ValidateCommunity(community string) error {
	if !communityPattern.MatchString(community) {
		return fmt.Errorf("invalid community '%s' (1-32 characters: letters, digits and _.@%%+=:-)", community)
	}
	return nil
}

func SetCommunity(community string) error {
	if err := ValidateCommunity(community); err != nil {
		return err
	}

	content := rewrite(readConfig(), "rocommunity", "rocommunity "+community+" default")
	content = rewrite(content, "rocommunity6", "rocommunity6 "+community+" default")
	if err := save(content); err != nil {
		return fmt.Errorf("failed to write %s: %w", ConfigFile, err)
	}

	for _, unit := range []string{snmpdService, vppSnmpAgentService} {
		systemctl("unmask", unit)
		if err := systemctl("enable", unit); err != nil {
			return fmt.Errorf("failed to enable %s: %w", unit, err)
		}
		if err := systemctl("restart", unit); err != nil {
			return fmt.Errorf("failed to start %s: %w", unit, err)
		}
	}
	return nil
}

func DeleteCommunity() error {
	content := rewrite(readConfig(), "rocommunity", "")
	content = rewrite(content, "rocommunity6", "")
	if err := save(content); err != nil {
		return fmt.Errorf("failed to write %s: %w", ConfigFile, err)
	}

	for _, unit := range []string{vppSnmpAgentService, snmpdService} {
		systemctl("stop", unit)
		systemctl("disable", unit)
	}
	return nil
}

func setText(name, value string) error {
	replacement := ""
	if value != "" {
		replacement = fmt.Sprintf("%-14s %s", name, value)
	}
	if err := save(rewrite(readConfig(), name, replacement)); err != nil {
		return fmt.Errorf("failed to write %s: %w", ConfigFile, err)
	}
	if Active() {
		return systemctl("reload", snmpdService)
	}
	return nil
}

func SetLocation(location string) error {
	return setText("sysLocation", location)
}

func SetContact(contact string) error {
	return setText("sysContact", contact)
}

func Status() string {
	settings := Load()
	var out strings.Builder
	line := func(label, value string) {
		out.WriteString(fmt.Sprintf("%-18s %s\n", label+":", value))
	}

	switch {
	case Active():
		agent := unitState("is-active", vppSnmpAgentService)
		line("SNMP agent", "active (snmpd-dataplane, vpp-snmp-agent "+agent+")")
	case settings.Community != "" && Enabled():
		line("SNMP agent", "enabled, not running")
	default:
		line("SNMP agent", "disabled (set service snmp community <STRING> to enable)")
		return out.String()
	}

	if settings.Community != "" {
		line("Community", "configured, read-only")
	}
	if settings.Location != "" {
		line("Location", settings.Location)
	}
	if settings.Contact != "" {
		line("Contact", settings.Contact)
	}
	for _, text := range strings.Split(readConfig(), "\n") {
		if value, found := directive(text, "agentAddress"); found {
			line("Listening", strings.ReplaceAll(value, ",", ", "))
		}
	}
	return out.String()
}

func Statistics() (string, error) {
	community := Load().Community
	if community == "" || !Active() {
		return "", fmt.Errorf("the SNMP agent is not running")
	}

	output, err := exec.Command("ip", "netns", "exec", "dataplane", "snmpwalk", "-v2c", "-c", community, "-On", "localhost", "1.3.6.1.2.1.11").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("the SNMP agent does not answer on localhost")
	}

	counters := []struct{ oid, name string }{
		{"1", "snmpInPkts"}, {"2", "snmpOutPkts"}, {"3", "snmpInBadVersions"},
		{"4", "snmpInBadCommunityNames"}, {"5", "snmpInBadCommunityUses"}, {"6", "snmpInASNParseErrs"},
		{"15", "snmpInGetRequests"}, {"16", "snmpInGetNexts"}, {"17", "snmpInSetRequests"},
		{"28", "snmpOutGetResponses"}, {"29", "snmpOutTraps"}, {"31", "snmpSilentDrops"},
	}

	var result strings.Builder
	for _, counter := range counters {
		prefix := ".1.3.6.1.2.1.11." + counter.oid + ".0 = "
		for _, line := range strings.Split(string(output), "\n") {
			if strings.HasPrefix(line, prefix) {
				value := strings.TrimSpace(strings.TrimPrefix(line, prefix))
				if _, number, found := strings.Cut(value, ": "); found {
					value = number
				}
				result.WriteString(fmt.Sprintf("%-26s %s\n", counter.name+":", value))
			}
		}
	}
	return result.String(), nil
}
