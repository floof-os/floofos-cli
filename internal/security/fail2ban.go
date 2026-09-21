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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	fail2banFloofLocal = "/etc/fail2ban/jail.d/floofos.local"
	fail2banFloofBan   = "/etc/fail2ban/action.d/floofos-nftables.conf"
)

type fail2banSettings struct {
	MaxRetry int
	BanTime  int
	FindTime int
	Port     int
}

func defaultFail2banSettings() fail2banSettings {
	return fail2banSettings{
		MaxRetry: 3,
		BanTime:  600,
		FindTime: 600,
		Port:     managementPort(),
	}
}

func readFail2banSettings() fail2banSettings {
	settings := defaultFail2banSettings()

	data, err := os.ReadFile(fail2banFloofLocal)
	if err != nil {
		return settings
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "maxretry"):
			fmt.Sscanf(line, "maxretry = %d", &settings.MaxRetry)
		case strings.HasPrefix(line, "bantime"):
			fmt.Sscanf(line, "bantime = %d", &settings.BanTime)
		case strings.HasPrefix(line, "findtime"):
			fmt.Sscanf(line, "findtime = %d", &settings.FindTime)
		case strings.HasPrefix(line, "port"):
			fmt.Sscanf(line, "port = %d", &settings.Port)
		}
	}

	return settings
}

func writeFail2banJail(settings fail2banSettings) error {
	if err := os.MkdirAll(filepath.Dir(fail2banFloofLocal), 0755); err != nil {
		return fmt.Errorf("failed to create jail.d directory: %w", err)
	}

	jailConfig := fmt.Sprintf(`[DEFAULT]
banaction = floofos-nftables
banaction_allports = floofos-nftables
maxretry = %d
bantime = %d
findtime = %d

[sshd]
enabled = true
port = %d
filter = sshd
logpath = /var/log/auth.log
`, settings.MaxRetry, settings.BanTime, settings.FindTime, settings.Port)

	return os.WriteFile(fail2banFloofLocal, []byte(jailConfig), 0644)
}

func writeFail2banAction() error {
	if err := os.MkdirAll(filepath.Dir(fail2banFloofBan), 0755); err != nil {
		return fmt.Errorf("failed to create action.d directory: %w", err)
	}

	nftCmd := "nft"
	if DataplaneNamespaceReady() {
		nftCmd = fmt.Sprintf("ip netns exec %s nft", dataplaneNamespace)
	}

	action := fmt.Sprintf(`[Definition]
actionstart =
actionstop =
actioncheck =
actionban = %s add element inet floofos <blset> { <ip> timeout <bantime>s }
actionunban = %s delete element inet floofos <blset> { <ip> } || true

[Init]
blset = blacklist4

[Init?family=inet6]
blset = blacklist6
`, nftCmd, nftCmd)

	return os.WriteFile(fail2banFloofBan, []byte(action), 0644)
}

func EnableFail2ban() error {
	if _, err := exec.LookPath("fail2ban-client"); err != nil {
		return fmt.Errorf("fail2ban not installed: %w", err)
	}

	if err := writeFail2banAction(); err != nil {
		return fmt.Errorf("failed to create ban action: %w", err)
	}

	if err := writeFail2banJail(readFail2banSettings()); err != nil {
		return fmt.Errorf("failed to create jail config: %w", err)
	}

	if !FirewallTableExists() {
		fmt.Println("Warning: firewall is not enabled, bans cannot be enforced")
		fmt.Println("Enable it with: set security firewall enable")
	}

	cmd := exec.Command("systemctl", "enable", "fail2ban.service")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to enable fail2ban: %w\nOutput: %s", err, output)
	}

	cmd = exec.Command("systemctl", "restart", "fail2ban.service")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to start fail2ban: %w\nOutput: %s", err, output)
	}

	return nil
}

func DisableFail2ban() error {
	cmd := exec.Command("systemctl", "stop", "fail2ban.service")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to stop fail2ban: %w\nOutput: %s", err, output)
	}

	cmd = exec.Command("systemctl", "disable", "fail2ban.service")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to disable fail2ban: %w\nOutput: %s", err, output)
	}

	return nil
}

func fail2banActive() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "fail2ban.service").Run() == nil
}

func GetFail2banStatus() (string, error) {
	var output strings.Builder

	cmd := exec.Command("systemctl", "is-active", "fail2ban.service")
	serviceOutput, err := cmd.CombinedOutput()

	status := strings.TrimSpace(string(serviceOutput))
	if err != nil {
		if status == "inactive" || status == "failed" {
			output.WriteString("Fail2ban: disabled\n")
			output.WriteString("\nTo enable: set security fail2ban enable\n")
			return output.String(), nil
		}
		return "unknown", fmt.Errorf("failed to check status: %w", err)
	}

	settings := readFail2banSettings()

	output.WriteString("Fail2ban: enabled\n")
	output.WriteString(fmt.Sprintf("Watched port: %d\n", settings.Port))
	output.WriteString(fmt.Sprintf("Max retry: %d attempts\n", settings.MaxRetry))
	output.WriteString(fmt.Sprintf("Ban time: %d seconds\n", settings.BanTime))
	output.WriteString(fmt.Sprintf("Find time: %d seconds\n", settings.FindTime))
	output.WriteString(fmt.Sprintf("Ban target: inet floofos blacklist (%s namespace)\n", activeNamespace()))

	jailOutput, jailErr := exec.Command("fail2ban-client", "status", "sshd").CombinedOutput()
	if jailErr == nil {
		currentlyBanned := 0
		totalBanned := 0

		for _, line := range strings.Split(string(jailOutput), "\n") {
			if strings.Contains(line, "Currently banned:") {
				fmt.Sscanf(strings.TrimSpace(line), "|- Currently banned: %d", &currentlyBanned)
			}
			if strings.Contains(line, "Total banned:") {
				fmt.Sscanf(strings.TrimSpace(line), "`- Total banned: %d", &totalBanned)
			}
		}

		output.WriteString(fmt.Sprintf("Currently banned: %d IPs\n", currentlyBanned))
		output.WriteString(fmt.Sprintf("Total banned: %d IPs\n", totalBanned))
	}

	if !FirewallTableExists() {
		output.WriteString("Warning: firewall is disabled, bans are not enforced\n")
	}

	return output.String(), nil
}

func GetBannedIPs() (string, error) {
	output, err := exec.Command("fail2ban-client", "status", "sshd").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("failed to get banned IPs: %w\nOutput: %s", err, output)
	}

	return string(output), nil
}

func SetMaxRetry(maxRetry int) error {
	if maxRetry < 1 || maxRetry > 100 {
		return fmt.Errorf("maxretry must be between 1 and 100")
	}

	settings := readFail2banSettings()
	settings.MaxRetry = maxRetry

	if err := writeFail2banJail(settings); err != nil {
		return err
	}

	return reloadFail2ban()
}

func SetBanTime(bantime int) error {
	if bantime < 60 {
		return fmt.Errorf("bantime must be at least 60 seconds")
	}

	settings := readFail2banSettings()
	settings.BanTime = bantime

	if err := writeFail2banJail(settings); err != nil {
		return err
	}

	return reloadFail2ban()
}

func UnbanIP(ip string) error {
	cmd := exec.Command("fail2ban-client", "set", "sshd", "unbanip", ip)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to unban IP: %w\nOutput: %s", err, output)
	}

	return nil
}

func reloadFail2ban() error {
	if !fail2banActive() {
		return nil
	}

	cmd := exec.Command("fail2ban-client", "reload")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to reload fail2ban: %w\nOutput: %s", err, output)
	}

	return nil
}
