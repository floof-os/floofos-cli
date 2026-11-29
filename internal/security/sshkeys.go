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
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

const (
	sshKeysDir       = "/home"
	sshdConfigFile   = "/etc/ssh/sshd_config"
	sshdConfigBackup = "/etc/ssh/sshd_config.floofos.backup"
)

var publicKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

func ValidatePublicKey(publicKey string) error {
	fields := strings.Fields(publicKey)
	if len(fields) < 2 || !publicKeyTypes[fields[0]] {
		return fmt.Errorf("expected an OpenSSH public key such as ssh-ed25519 AAAA... user@host")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(blob) < 4 {
		return fmt.Errorf("the key data of the %s key is not valid base64", fields[0])
	}
	length := int(binary.BigEndian.Uint32(blob[:4]))
	if length > len(blob)-4 || string(blob[4:4+length]) != fields[0] {
		return fmt.Errorf("the key data does not belong to a %s key", fields[0])
	}
	return nil
}

func authorizedKeysFile(username string) (string, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("user %s does not exist", username)
	}
	return filepath.Join(account.HomeDir, ".ssh", "authorized_keys"), nil
}

func AddSSHKey(username, publicKey string) error {
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}
	if err := ValidatePublicKey(publicKey); err != nil {
		return err
	}

	authKeysFile, err := authorizedKeysFile(username)
	if err != nil {
		return err
	}
	sshDir := filepath.Dir(authKeysFile)
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return fmt.Errorf("failed to create .ssh directory: %w", err)
	}

	if output, err := exec.Command("chown", username+":"+username, sshDir).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to set ownership: %w\nOutput: %s", err, output)
	}

	existingKeys := ""
	if data, err := os.ReadFile(authKeysFile); err == nil {
		existingKeys = string(data)
	}

	for _, line := range strings.Split(existingKeys, "\n") {
		if strings.TrimSpace(line) == strings.TrimSpace(publicKey) {
			return nil
		}
	}

	newContent := existingKeys
	if !strings.HasSuffix(newContent, "\n") && newContent != "" {
		newContent += "\n"
	}
	newContent += publicKey + "\n"

	if err := os.WriteFile(authKeysFile, []byte(newContent), 0600); err != nil {
		return fmt.Errorf("failed to write authorized_keys: %w", err)
	}

	if output, err := exec.Command("chown", username+":"+username, authKeysFile).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to set key ownership: %w\nOutput: %s", err, output)
	}

	return nil
}

func DeleteSSHKey(username, publicKey string) error {
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}

	authKeysFile, err := authorizedKeysFile(username)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(authKeysFile)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("failed to read authorized_keys: %w", err)
	}

	var kept []string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(line) == "" || publicKey == "" || strings.TrimSpace(line) == strings.TrimSpace(publicKey) {
			continue
		}
		kept = append(kept, line)
	}

	if len(kept) == 0 {
		if err := os.Remove(authKeysFile); err != nil {
			return fmt.Errorf("failed to delete SSH keys: %w", err)
		}
		return nil
	}
	return os.WriteFile(authKeysFile, []byte(strings.Join(kept, "\n")+"\n"), 0600)
}

func ListSSHKeys() (string, error) {
	var output strings.Builder

	entries, err := os.ReadDir(sshKeysDir)
	if err != nil {
		return "", fmt.Errorf("failed to read home directory: %w", err)
	}

	foundKeys := false
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		username := entry.Name()
		authKeysFile := filepath.Join(sshKeysDir, username, ".ssh", "authorized_keys")

		if _, err := os.Stat(authKeysFile); os.IsNotExist(err) {
			continue
		}

		data, err := os.ReadFile(authKeysFile)
		if err != nil {
			continue
		}

		var validKeys []string
		for _, key := range strings.Split(string(data), "\n") {
			key = strings.TrimSpace(key)
			if key != "" && !strings.HasPrefix(key, "#") {
				validKeys = append(validKeys, key)
			}
		}

		if len(validKeys) > 0 {
			output.WriteString(fmt.Sprintf("user %s:\n", username))
			for i, key := range validKeys {
				keyPreview := key
				if len(keyPreview) > 70 {
					keyPreview = keyPreview[:70] + "..."
				}
				output.WriteString(fmt.Sprintf("  %d. %s\n", i+1, keyPreview))
			}
			foundKeys = true
		}
	}

	if !foundKeys {
		output.WriteString("no ssh keys configured\n")
	}

	return output.String(), nil
}

func EnablePasswordAuth() error {
	return setPasswordAuth(true)
}

func DisablePasswordAuth() error {
	return setPasswordAuth(false)
}

func setPasswordAuth(enable bool) error {
	if _, err := os.Stat(sshdConfigBackup); os.IsNotExist(err) {
		cmd := exec.Command("cp", sshdConfigFile, sshdConfigBackup)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to backup sshd_config: %w\nOutput: %s", err, output)
		}
	}

	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read sshd_config: %w", err)
	}

	config := string(data)
	lines := strings.Split(config, "\n")

	value := "no"
	if enable {
		value = "yes"
	}

	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "PasswordAuthentication") {
			lines[i] = fmt.Sprintf("PasswordAuthentication %s", value)
			found = true
			break
		}
	}

	if !found {
		lines = append(lines, fmt.Sprintf("PasswordAuthentication %s", value))
	}

	newConfig := strings.Join(lines, "\n")
	if err := os.WriteFile(sshdConfigFile, []byte(newConfig), 0644); err != nil {
		return fmt.Errorf("failed to write sshd_config: %w", err)
	}

	if err := restartSSHService(); err != nil {
		return err
	}

	return nil
}

func GetSSHConfig() (string, error) {
	var output strings.Builder

	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return "", fmt.Errorf("failed to read sshd_config: %w", err)
	}

	config := string(data)
	lines := strings.Split(config, "\n")

	settings := map[string]string{
		"PasswordAuthentication": "yes",
		"PubkeyAuthentication":   "yes",
		"PermitRootLogin":        "no",
		"Port":                   "22",
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}

		for key := range settings {
			if strings.HasPrefix(trimmed, key) {
				parts := strings.Fields(trimmed)
				if len(parts) >= 2 {
					settings[key] = parts[1]
				}
			}
		}
	}

	listenAddr, _ := GetListenAddress()

	statusOutput, _ := exec.Command("systemctl", "is-active", "ssh-dataplane.service").CombinedOutput()
	status := strings.TrimSpace(string(statusOutput))
	if status == "active" {
		status = "active (dataplane namespace)"
	}

	output.WriteString(fmt.Sprintf("SSH server:        %s\n", status))
	output.WriteString(fmt.Sprintf("Port:              %s\n", settings["Port"]))
	output.WriteString(fmt.Sprintf("Listen address:    %s\n", listenAddr))
	output.WriteString(fmt.Sprintf("Root login:        %s\n", formatEnabled(settings["PermitRootLogin"])))
	output.WriteString(fmt.Sprintf("Password auth:     %s\n", formatEnabled(settings["PasswordAuthentication"])))
	output.WriteString(fmt.Sprintf("Public key auth:   %s\n", formatEnabled(settings["PubkeyAuthentication"])))
	output.WriteString(fmt.Sprintf("Rate limit:        %d new connections/minute\n", GetSSHRateLimit()))

	return output.String(), nil
}

func formatEnabled(value string) string {
	switch value {
	case "yes":
		return "enabled"
	case "no":
		return "disabled"
	default:
		return value
	}
}

func SetSSHPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}

	if _, err := os.Stat(sshdConfigBackup); os.IsNotExist(err) {
		cmd := exec.Command("cp", sshdConfigFile, sshdConfigBackup)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to backup sshd_config: %w\nOutput: %s", err, output)
		}
	}

	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read sshd_config: %w", err)
	}

	config := string(data)
	lines := strings.Split(config, "\n")

	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Port ") || strings.HasPrefix(trimmed, "#Port ") {
			lines[i] = fmt.Sprintf("Port %d", port)
			found = true
			break
		}
	}

	if !found {
		for i, line := range lines {
			if strings.Contains(line, "AddressFamily") {
				lines = append(lines[:i], append([]string{fmt.Sprintf("Port %d", port)}, lines[i:]...)...)
				break
			}
		}
	}

	newConfig := strings.Join(lines, "\n")
	if err := os.WriteFile(sshdConfigFile, []byte(newConfig), 0644); err != nil {
		return fmt.Errorf("failed to write sshd_config: %w", err)
	}

	if err := updateFail2banSSHPort(port); err != nil {
		fmt.Printf("Warning: failed to update fail2ban SSH port: %v\n", err)
	}

	if err := restartSSHService(); err != nil {
		return err
	}

	return nil
}

func restartSSHService() error {
	resetCmd := exec.Command("systemctl", "reset-failed", "ssh-dataplane.service")
	resetCmd.Stdout = nil
	resetCmd.Stderr = nil
	resetCmd.Run()

	cmd := exec.Command("systemctl", "restart", "ssh-dataplane.service", "--no-block", "--quiet")
	cmd.Stdout = nil
	cmd.Stderr = nil
	devNull, _ := os.Open(os.DevNull)
	if devNull != nil {
		cmd.Stdout = devNull
		cmd.Stderr = devNull
		defer devNull.Close()
	}
	cmd.Run()

	for i := 0; i < 10; i++ {
		time.Sleep(500 * time.Millisecond)
		checkCmd := exec.Command("systemctl", "is-active", "--quiet", "ssh-dataplane.service")
		err := checkCmd.Run()
		if err == nil {
			return nil
		}

		failCheckCmd := exec.Command("systemctl", "is-failed", "--quiet", "ssh-dataplane.service")
		if failCheckCmd.Run() == nil {
			statusCmd := exec.Command("journalctl", "-u", "ssh-dataplane.service", "-n", "10", "--no-pager")
			statusOutput, _ := statusCmd.CombinedOutput()
			return fmt.Errorf("failed to restart SSH: service failed\nLog: %s", string(statusOutput))
		}
	}

	return nil
}

func SetRootLogin(enable bool) error {
	if _, err := os.Stat(sshdConfigBackup); os.IsNotExist(err) {
		cmd := exec.Command("cp", sshdConfigFile, sshdConfigBackup)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to backup sshd_config: %w\nOutput: %s", err, output)
		}
	}

	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read sshd_config: %w", err)
	}

	config := string(data)
	lines := strings.Split(config, "\n")

	value := "no"
	if enable {
		value = "yes"
	}

	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "PermitRootLogin") || strings.HasPrefix(trimmed, "#PermitRootLogin") {
			lines[i] = fmt.Sprintf("PermitRootLogin %s", value)
			found = true
			break
		}
	}

	if !found {
		lines = append(lines, fmt.Sprintf("PermitRootLogin %s", value))
	}

	newConfig := strings.Join(lines, "\n")
	if err := os.WriteFile(sshdConfigFile, []byte(newConfig), 0644); err != nil {
		return fmt.Errorf("failed to write sshd_config: %w", err)
	}

	if err := restartSSHService(); err != nil {
		return err
	}

	return nil
}

func GetSSHPort() (int, error) {
	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return 22, fmt.Errorf("failed to read sshd_config: %w", err)
	}

	config := string(data)
	lines := strings.Split(config, "\n")

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Port ") {
			var port int
			fmt.Sscanf(trimmed, "Port %d", &port)
			if port > 0 {
				return port, nil
			}
		}
	}

	return 22, nil
}

func updateFail2banSSHPort(port int) error {
	if _, err := os.Stat(fail2banFloofLocal); err != nil {
		return nil
	}

	return updateFail2ban(func(settings *fail2banSettings) { settings.Port = port })
}

var defaultListenAddresses = []string{"0.0.0.0", "::"}

func listenAddresses(lines []string) []string {
	var addresses []string
	for _, line := range lines {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "ListenAddress" {
			addresses = append(addresses, fields[1])
		}
	}
	return addresses
}

func isDefaultListen(addresses []string) bool {
	if len(addresses) != len(defaultListenAddresses) {
		return len(addresses) == 0
	}
	for _, address := range addresses {
		if address != defaultListenAddresses[0] && address != defaultListenAddresses[1] {
			return false
		}
	}
	return true
}

func writeListenAddresses(addresses []string) error {
	if _, err := os.Stat(sshdConfigBackup); os.IsNotExist(err) {
		if output, err := exec.Command("cp", sshdConfigFile, sshdConfigBackup).CombinedOutput(); err != nil {
			return fmt.Errorf("failed to backup sshd_config: %w\nOutput: %s", err, output)
		}
	}

	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read sshd_config: %w", err)
	}

	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		if len(fields) >= 1 && (fields[0] == "ListenAddress" || fields[0] == "AddressFamily") {
			continue
		}
		kept = append(kept, line)
	}

	var insert []string
	for _, address := range addresses {
		insert = append(insert, "ListenAddress "+address)
	}

	position := len(kept)
	for index, line := range kept {
		if fields := strings.Fields(line); len(fields) >= 1 && fields[0] == "Match" {
			position = index
			break
		}
	}
	for position > 0 && strings.TrimSpace(kept[position-1]) == "" {
		position--
	}
	updated := append(append(append([]string{}, kept[:position]...), insert...), kept[position:]...)

	if err := os.WriteFile(sshdConfigFile, []byte(strings.Join(updated, "\n")), 0644); err != nil {
		return fmt.Errorf("failed to write sshd_config: %w", err)
	}
	return restartSSHService()
}

func AddListenAddress(address string) error {
	if address == "" {
		return fmt.Errorf("address cannot be empty")
	}
	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read sshd_config: %w", err)
	}

	current := listenAddresses(strings.Split(string(data), "\n"))
	if isDefaultListen(current) {
		current = nil
	}
	for _, existing := range current {
		if existing == address {
			return nil
		}
	}
	return writeListenAddresses(append(current, address))
}

func RemoveListenAddress(address string) error {
	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read sshd_config: %w", err)
	}

	var kept []string
	for _, existing := range listenAddresses(strings.Split(string(data), "\n")) {
		if address != "" && existing != address {
			kept = append(kept, existing)
		}
	}
	if len(kept) == 0 {
		kept = defaultListenAddresses
	}
	return writeListenAddresses(kept)
}

func GetListenAddress() (string, error) {
	data, err := os.ReadFile(sshdConfigFile)
	if err != nil {
		return "0.0.0.0", fmt.Errorf("failed to read sshd_config: %w", err)
	}

	config := string(data)
	lines := strings.Split(config, "\n")

	var addresses []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ListenAddress ") {
			parts := strings.Fields(trimmed)
			if len(parts) >= 2 {
				addresses = append(addresses, parts[1])
			}
		}
	}

	if len(addresses) == 0 {
		return "0.0.0.0", nil
	}

	return strings.Join(addresses, ", "), nil
}
