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
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

const (
	DefaultTelnetPort = 23
	telnetSocket      = "floofos-telnet.socket"
)

var (
	telnetDropIn = "/etc/systemd/system/floofos-telnet.socket.d/floofos.conf"
	systemctl    = func(args ...string) error { return exec.Command("systemctl", args...).Run() }
)

type TelnetSettings struct {
	Enabled   bool
	Port      int
	Addresses []string
}

func ReadTelnet() TelnetSettings {
	settings := TelnetSettings{Port: DefaultTelnetPort}

	if data, err := os.ReadFile(telnetDropIn); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			value, found := strings.CutPrefix(strings.TrimSpace(line), "ListenStream=")
			if !found || value == "" {
				continue
			}
			if address, err := netip.ParseAddrPort(value); err == nil {
				settings.Port = int(address.Port())
				settings.Addresses = append(settings.Addresses, address.Addr().String())
			} else if port, err := strconv.Atoi(value); err == nil {
				settings.Port = port
			}
		}
	}

	settings.Enabled = systemctl("is-enabled", "--quiet", telnetSocket) == nil
	return settings
}

func telnetDropInContent(settings TelnetSettings) string {
	lines := []string{"[Socket]", "ListenStream="}
	if len(settings.Addresses) == 0 {
		lines = append(lines, "ListenStream="+strconv.Itoa(settings.Port))
	}
	for _, address := range settings.Addresses {
		parsed, _ := netip.ParseAddr(address)
		lines = append(lines, "ListenStream="+netip.AddrPortFrom(parsed, uint16(settings.Port)).String())
	}
	return strings.Join(lines, "\n") + "\n"
}

func applyTelnet(settings TelnetSettings) error {
	changed, err := writeChanged(telnetDropIn, telnetDropInContent(settings))
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", telnetDropIn, err)
	}

	if changed {
		if err := systemctl("daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %w", err)
		}
	}

	protectedPort := 0
	if settings.Enabled {
		protectedPort = settings.Port
		if err := systemctl("enable", "--now", telnetSocket); err != nil {
			return fmt.Errorf("failed to start the telnet server: %w", err)
		}
		if changed {
			if err := systemctl("restart", telnetSocket); err != nil {
				return fmt.Errorf("failed to restart the telnet server: %w", err)
			}
		}
	} else if err := systemctl("disable", "--now", telnetSocket); err != nil {
		return fmt.Errorf("failed to stop the telnet server: %w", err)
	}

	return SetTelnetProtection(protectedPort)
}

func updateTelnet(update func(*TelnetSettings)) error {
	settings := ReadTelnet()
	update(&settings)
	return applyTelnet(settings)
}

func EnableTelnet() error {
	return updateTelnet(func(settings *TelnetSettings) { settings.Enabled = true })
}

func DisableTelnet() error {
	return updateTelnet(func(settings *TelnetSettings) { settings.Enabled = false })
}

func SetTelnetPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return updateTelnet(func(settings *TelnetSettings) { settings.Port = port })
}

func AddTelnetListenAddress(address string) error {
	return updateTelnet(func(settings *TelnetSettings) {
		for _, existing := range settings.Addresses {
			if existing == address {
				return
			}
		}
		settings.Addresses = append(settings.Addresses, address)
		sort.Strings(settings.Addresses)
	})
}

func RemoveTelnetListenAddress(address string) error {
	return updateTelnet(func(settings *TelnetSettings) {
		var kept []string
		for _, existing := range settings.Addresses {
			if address != "" && existing != address {
				kept = append(kept, existing)
			}
		}
		settings.Addresses = kept
	})
}

func TelnetStatus() string {
	settings := ReadTelnet()

	state := "disabled"
	if settings.Enabled {
		state = "enabled"
		if systemctl("is-active", "--quiet", telnetSocket) != nil {
			state = "enabled, not listening"
		}
	}

	listen := "every address"
	if len(settings.Addresses) > 0 {
		listen = strings.Join(settings.Addresses, ", ")
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("%-18s %s\n", "Telnet server:", state))
	if !settings.Enabled {
		return out.String()
	}
	out.WriteString(fmt.Sprintf("%-18s %d\n", "Port:", settings.Port))
	out.WriteString(fmt.Sprintf("%-18s %s\n", "Listen address:", listen))
	out.WriteString(fmt.Sprintf("%-18s %d new connections/minute\n", "Rate limit:", GetTelnetRateLimit()))
	out.WriteString(fmt.Sprintf("%-18s %s\n", "Warning:", "telnet sends passwords in clear text, prefer ssh"))
	return out.String()
}
