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
	"strconv"

	"github.com/floof-os/floofos-cli/internal/security"
)

var readTelnet = security.ReadTelnet

func setTelnetService(args []string) {
	var err error
	switch {
	case len(args) == 0:
		err = security.EnableTelnet()
		if err == nil {
			fmt.Println("warning: telnet sends passwords in clear text, prefer ssh")
		}
	case len(args) == 2 && (args[0] == "port" || args[0] == "rate-limit"):
		number, convErr := strconv.Atoi(args[1])
		if convErr != nil {
			fmt.Printf("error: invalid number '%s'\n", args[1])
			return
		}
		if args[0] == "port" {
			err = security.SetTelnetPort(number)
		} else {
			err = security.SetTelnetRateLimit(number)
		}
	case len(args) == 2 && args[0] == "listen-address":
		address, parseErr := netip.ParseAddr(args[1])
		if parseErr != nil || address.Zone() != "" {
			fmt.Printf("error: invalid listen-address '%s' (expected an IPv4 or IPv6 address)\n", args[1])
			return
		}
		err = security.AddTelnetListenAddress(address.String())
	default:
		fmt.Println("Usage: set service telnet [listen-address <IP> | port <PORT> | rate-limit <N>]")
		return
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
		auditLogError(fmt.Sprintf("Failed to set service telnet: %v", err))
		return
	}
	auditLogInfo("Telnet settings changed")
}

func deleteTelnetService(args []string) bool {
	var err error
	switch {
	case len(args) == 0:
		err = security.DisableTelnet()
	case len(args) == 1 && args[0] == "port":
		err = security.SetTelnetPort(security.DefaultTelnetPort)
	case len(args) == 1 && args[0] == "rate-limit":
		err = security.SetTelnetRateLimit(security.DefaultTelnetRateLimit)
	case len(args) <= 2 && args[0] == "listen-address":
		address := ""
		if len(args) == 2 {
			address = args[1]
		}
		err = security.RemoveTelnetListenAddress(address)
	default:
		return false
	}

	if err != nil {
		fmt.Printf("error: %v\n", err)
		auditLogError(fmt.Sprintf("Failed to delete service telnet %v: %v", args, err))
	}
	return true
}

func telnetConfigLines(all bool) []string {
	settings := readTelnet()
	if !settings.Enabled {
		return nil
	}

	lines := []string{"set service telnet"}
	if all || settings.Port != security.DefaultTelnetPort {
		lines = append(lines, fmt.Sprintf("set service telnet port %d", settings.Port))
	}
	for _, address := range settings.Addresses {
		lines = append(lines, "set service telnet listen-address "+address)
	}
	if limit := security.GetTelnetRateLimit(); all || limit != security.DefaultTelnetRateLimit {
		lines = append(lines, fmt.Sprintf("set service telnet rate-limit %d", limit))
	}
	return lines
}

func showTelnetHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("<cr>", "Enable the telnet server (passwords are sent in clear text)")
		helpRow("listen-address", "Address the telnet server listens on (default: every address)")
		helpRow("port", fmt.Sprintf("TCP port (default: %d)", security.DefaultTelnetPort))
		helpRow("rate-limit", fmt.Sprintf("New connections per minute (default: %d)", security.DefaultTelnetRateLimit))
	case len(args) == 1:
		switch args[0] {
		case "port":
			helpRow("<1-65535>", "TCP port")
		case "rate-limit":
			helpRow("<1-1000>", "New connections per minute")
		case "listen-address":
			helpRow("<ip-address>", "IPv4 or IPv6 address, repeat for more than one")
		default:
			fmt.Printf("unknown input `%s?'\n", args[0])
		}
	case len(args) == 2 && (args[0] == "port" || args[0] == "rate-limit" || args[0] == "listen-address"):
		helpRow("<cr>", "Apply configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}

func showTelnetDeleteHelp(args []string) {
	switch {
	case len(args) == 0:
		helpRow("<cr>", "Disable the telnet server")
		helpRow("listen-address", "Listen on every address again, or drop one address")
		helpRow("port", fmt.Sprintf("Reset the port to its default (%d)", security.DefaultTelnetPort))
		helpRow("rate-limit", fmt.Sprintf("Reset the rate limit to its default (%d)", security.DefaultTelnetRateLimit))
	case len(args) == 1 && args[0] == "listen-address":
		helpRow("<cr>", "Listen on every address")
		for _, address := range readTelnet().Addresses {
			helpRow(address, "Listen address")
		}
	case len(args) == 1 && (args[0] == "port" || args[0] == "rate-limit"), len(args) == 2 && args[0] == "listen-address":
		helpRow("<cr>", "Delete configuration")
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}
