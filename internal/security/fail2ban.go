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
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultMaxRetry = 3
	DefaultBanTime  = 600
	DefaultFindTime = 600

	telnetJail = "floofos-telnet"
)

var (
	fail2banFloofLocal = "/etc/fail2ban/jail.d/floofos.local"
	fail2banFloofBan   = "/etc/fail2ban/action.d/floofos-nftables.conf"
	fail2banClient     = "fail2ban-client"
)

type fail2banSettings struct {
	MaxRetry   int
	BanTime    int
	FindTime   int
	Port       int
	TelnetPort int
}

type LoginProtection struct {
	Enabled  bool
	MaxRetry int
	BanTime  int
	FindTime int
}

func defaultFail2banSettings() fail2banSettings {
	return fail2banSettings{
		MaxRetry: DefaultMaxRetry,
		BanTime:  DefaultBanTime,
		FindTime: DefaultFindTime,
		Port:     managementPort(),
	}
}

func readFail2banSettings() fail2banSettings {
	settings := defaultFail2banSettings()

	data, err := os.ReadFile(fail2banFloofLocal)
	if err != nil {
		return settings
	}

	section := ""
	telnetEnabled := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			continue
		}

		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		number, err := strconv.Atoi(value)
		if err != nil || number <= 0 {
			if section == telnetJail && key == "enabled" {
				telnetEnabled = value == "true"
			}
			continue
		}

		switch section + "." + key {
		case "DEFAULT.maxretry":
			settings.MaxRetry = number
		case "DEFAULT.bantime":
			settings.BanTime = number
		case "DEFAULT.findtime":
			settings.FindTime = number
		case "sshd.port":
			settings.Port = number
		case telnetJail + ".port":
			settings.TelnetPort = number
		}
	}

	if !telnetEnabled {
		settings.TelnetPort = 0
	}
	return settings
}

func fail2banJail(settings fail2banSettings) string {
	jail := fmt.Sprintf(`[DEFAULT]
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

	if settings.TelnetPort > 0 {
		jail += fmt.Sprintf(`
[%s]
enabled = true
port = %d
filter = pam-generic[_daemon=login]
logpath = /var/log/auth.log
`, telnetJail, settings.TelnetPort)
	}

	return jail
}

func fail2banAction() string {
	return fmt.Sprintf(`[Definition]
actionstart =
actionstop =
actioncheck =
actionban = ip netns exec %[1]s nft add element inet floofos <blset> { <ip> timeout <bantime>s }
actionunban = ip netns exec %[1]s nft delete element inet floofos <blset> { <ip> } || true

[Init]
blset = blacklist4

[Init?family=inet6]
blset = blacklist6
`, dataplaneNamespace)
}

func writeChanged(path, content string) (bool, error) {
	if current, err := os.ReadFile(path); err == nil && string(current) == content {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false, err
	}
	return true, os.WriteFile(path, []byte(content), 0644)
}

func writeFail2banFiles(settings fail2banSettings) (bool, error) {
	actionChanged, err := writeChanged(fail2banFloofBan, fail2banAction())
	if err != nil {
		return false, fmt.Errorf("failed to write the ban action: %w", err)
	}
	jailChanged, err := writeChanged(fail2banFloofLocal, fail2banJail(settings))
	if err != nil {
		return false, fmt.Errorf("failed to write the jail: %w", err)
	}
	return actionChanged || jailChanged, nil
}

func fail2banEnabled() bool {
	return systemctl("is-enabled", "--quiet", "fail2ban.service") == nil
}

func ReadLoginProtection() LoginProtection {
	settings := readFail2banSettings()
	return LoginProtection{
		Enabled:  fail2banEnabled(),
		MaxRetry: settings.MaxRetry,
		BanTime:  settings.BanTime,
		FindTime: settings.FindTime,
	}
}

func EnableFail2ban() error {
	if _, err := exec.LookPath(fail2banClient); err != nil {
		return fmt.Errorf("fail2ban not installed: %w", err)
	}

	if _, err := writeFail2banFiles(readFail2banSettings()); err != nil {
		return err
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
	return systemctl("is-active", "--quiet", "fail2ban.service") == nil
}

func bannedAddresses(output string) []string {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimLeft(line, "|`- \t")
		if key, value, found := strings.Cut(trimmed, ":"); found && strings.TrimSpace(key) == "Banned IP list" {
			return strings.Fields(value)
		}
	}
	return nil
}

func LoginProtectionStatus() string {
	protection := ReadLoginProtection()
	settings := readFail2banSettings()

	var out strings.Builder
	state := "disabled"
	if protection.Enabled {
		state = "enabled"
		if !fail2banActive() {
			state = "enabled, not running"
		}
	}
	out.WriteString(fmt.Sprintf("%-18s %s\n", "Login protection:", state))
	out.WriteString(fmt.Sprintf("%-18s %d failed logins within %d seconds\n", "Ban after:", protection.MaxRetry, protection.FindTime))
	out.WriteString(fmt.Sprintf("%-18s %d seconds\n", "Ban time:", protection.BanTime))

	services := fmt.Sprintf("ssh (port %d)", settings.Port)
	jails := []string{"sshd"}
	if settings.TelnetPort > 0 {
		services += fmt.Sprintf(", telnet (port %d)", settings.TelnetPort)
		jails = append(jails, telnetJail)
	}
	out.WriteString(fmt.Sprintf("%-18s %s\n", "Watched services:", services))

	if !protection.Enabled || !fail2banActive() {
		return out.String()
	}

	banned := map[string]bool{}
	for _, jail := range jails {
		output, err := exec.Command(fail2banClient, "status", jail).CombinedOutput()
		if err != nil {
			continue
		}
		for _, address := range bannedAddresses(string(output)) {
			banned[address] = true
		}
	}

	var addresses []string
	for address := range banned {
		addresses = append(addresses, address)
	}
	sort.Strings(addresses)

	out.WriteString(fmt.Sprintf("%-18s %d\n", "Banned addresses:", len(addresses)))
	for _, address := range addresses {
		out.WriteString("  " + address + "\n")
	}
	return out.String()
}

var protectionRanges = map[string][2]int{
	"max-retry": {1, 100},
	"ban-time":  {60, 604800},
	"find-time": {60, 86400},
}

func CheckProtectionValue(name string, value int) error {
	limits, known := protectionRanges[name]
	if known && (value < limits[0] || value > limits[1]) {
		return fmt.Errorf("%s must be between %d and %d", name, limits[0], limits[1])
	}
	return nil
}

func updateFail2ban(update func(*fail2banSettings)) error {
	settings := readFail2banSettings()
	update(&settings)

	changed, err := writeFail2banFiles(settings)
	if err != nil || !changed {
		return err
	}

	return reloadFail2ban()
}

func SetMaxRetry(maxRetry int) error {
	if err := CheckProtectionValue("max-retry", maxRetry); err != nil {
		return err
	}
	return updateFail2ban(func(settings *fail2banSettings) { settings.MaxRetry = maxRetry })
}

func SetBanTime(bantime int) error {
	if err := CheckProtectionValue("ban-time", bantime); err != nil {
		return err
	}
	return updateFail2ban(func(settings *fail2banSettings) { settings.BanTime = bantime })
}

func SetFindTime(findtime int) error {
	if err := CheckProtectionValue("find-time", findtime); err != nil {
		return err
	}
	return updateFail2ban(func(settings *fail2banSettings) { settings.FindTime = findtime })
}

func SetTelnetProtection(port int) error {
	return updateFail2ban(func(settings *fail2banSettings) { settings.TelnetPort = port })
}

func SyncFail2ban() error {
	if !fail2banEnabled() {
		return nil
	}
	return updateFail2ban(func(settings *fail2banSettings) { settings.Port = managementPort() })
}

func UnbanIP(ip string) error {
	cmd := exec.Command(fail2banClient, "set", "sshd", "unbanip", ip)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to unban IP: %w\nOutput: %s", err, output)
	}

	return nil
}

func reloadFail2ban() error {
	if !fail2banActive() {
		return nil
	}

	cmd := exec.Command(fail2banClient, "reload")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to reload fail2ban: %w\nOutput: %s", err, output)
	}

	return nil
}
