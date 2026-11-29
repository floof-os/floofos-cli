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
)

const (
	firewallSettingsFile   = "/etc/floofctl/firewall.json"
	dataplaneNamespace     = "dataplane"
	DefaultSSHRateLimit    = 5
	DefaultTelnetRateLimit = 5
)

type firewallSettings struct {
	SSHRateLimit    int `json:"ssh_rate_limit"`
	TelnetRateLimit int `json:"telnet_rate_limit,omitempty"`
}

func DataplaneNamespaceReady() bool {
	for _, base := range []string{"/var/run/netns/", "/run/netns/"} {
		if _, err := os.Stat(base + dataplaneNamespace); err == nil {
			return true
		}
	}
	return false
}

func NFT(args ...string) ([]byte, error) {
	if DataplaneNamespaceReady() {
		return exec.Command("ip", append([]string{"netns", "exec", dataplaneNamespace, "nft"}, args...)...).CombinedOutput()
	}
	return exec.Command("nft", args...).CombinedOutput()
}

func readFirewallSettings() firewallSettings {
	settings := firewallSettings{SSHRateLimit: DefaultSSHRateLimit, TelnetRateLimit: DefaultTelnetRateLimit}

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
	if stored.TelnetRateLimit > 0 {
		settings.TelnetRateLimit = stored.TelnetRateLimit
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

func GetTelnetRateLimit() int {
	return readFirewallSettings().TelnetRateLimit
}

func checkRateLimit(limit int) error {
	if limit < 1 || limit > 1000 {
		return fmt.Errorf("rate limit must be between 1 and 1000 connections per minute")
	}
	return nil
}

func SetSSHRateLimit(limit int) error {
	if err := checkRateLimit(limit); err != nil {
		return err
	}

	settings := readFirewallSettings()
	settings.SSHRateLimit = limit
	return writeFirewallSettings(settings)
}

func SetTelnetRateLimit(limit int) error {
	if err := checkRateLimit(limit); err != nil {
		return err
	}

	settings := readFirewallSettings()
	settings.TelnetRateLimit = limit
	return writeFirewallSettings(settings)
}

func managementPort() int {
	port, err := GetSSHPort()
	if err != nil || port <= 0 {
		return 22
	}
	return port
}
