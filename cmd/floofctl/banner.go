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
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	releaseFile     = "/etc/floofos-release"
	lastBinary      = "last"
	systemctlBinary = "systemctl"
	whoBinary       = "who"
	dmiDir          = "/sys/class/dmi/id"
)

func floofosRelease() string {
	if data, err := os.ReadFile(releaseFile); err == nil && strings.TrimSpace(string(data)) != "" {
		return strings.TrimSpace(string(data))
	}
	return "unknown"
}

func commandFields(name string, args ...string) [][]string {
	output, _ := exec.Command(name, args...).CombinedOutput()
	var lines [][]string
	for _, line := range strings.Split(string(output), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			lines = append(lines, fields)
		}
	}
	return lines
}

var birdc = func(args ...string) string {
	output, _ := exec.Command("ip", append([]string{"netns", "exec", "dataplane", "birdc"}, args...)...).CombinedOutput()
	return string(output)
}

func vppVersion() string {
	for _, line := range strings.Split(vppctl("show", "version"), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "vpp" {
			return strings.TrimPrefix(fields[1], "v")
		}
	}
	return ""
}

func birdVersion() string {
	for _, line := range strings.Split(birdc("show", "status"), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "BIRD" {
			return fields[1]
		}
	}
	return ""
}

func versionOrDown(name, version string) string {
	if version == "" {
		return name + " (not running)"
	}
	return name + " " + version
}

func kernelVersion() string {
	for _, fields := range commandFields("uname", "-r") {
		return fields[0]
	}
	return "unknown"
}

func hardwareModel() string {
	var parts []string
	for _, name := range []string{"sys_vendor", "product_name"} {
		if data, err := os.ReadFile(dmiDir + "/" + name); err == nil && strings.TrimSpace(string(data)) != "" {
			parts = append(parts, strings.TrimSpace(string(data)))
		}
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, " ")
}

func routerHostname() string {
	if currentHostname != "" {
		return currentHostname
	}
	name, _ := os.Hostname()
	return name
}

func showVersion() {
	var out strings.Builder
	line := func(label, value string) {
		out.WriteString(fmt.Sprintf("%-18s %s\n", label+":", value))
	}
	line("Hostname", routerHostname())
	line("Model", hardwareModel())
	line("FloofOS", fmt.Sprintf("%s (%s)", floofosRelease(), runtime.GOARCH))
	line("Kernel", kernelVersion())
	line("Dataplane", versionOrDown("VPP", vppVersion()))
	line("Control plane", versionOrDown("BIRD", birdVersion()))
	fmt.Print(out.String())
}

func loginBanner(user string) string {
	lines := []string{fmt.Sprintf("FloofOS %s (%s)", floofosRelease(), runtime.GOARCH)}
	if previous := previousLogin(user, loginTTY()); previous != "" {
		lines = append(lines, "Last login: "+previous)
	}
	for _, unit := range failedServices() {
		lines = append(lines, "WARNING: "+unit+" failed during boot")
	}
	return strings.Join(lines, "\n")
}

func failedServices() []string {
	output, err := exec.Command(systemctlBinary, "list-units", "--type=service", "--state=failed", "--plain", "--no-legend").Output()
	if err != nil {
		return nil
	}
	var units []string
	for _, line := range strings.Split(string(output), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			units = append(units, fields[0])
		}
	}
	return units
}

func currentTTY() string {
	target, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(target, "/dev/")
}

var loginTerminal string

func loginTTY() string {
	tty := loginTerminal
	if tty == "" {
		tty = currentTTY()
	}
	tty = strings.TrimSuffix(strings.TrimPrefix(tty, "/dev/"), " (deleted)")
	if !strings.HasPrefix(tty, "pts/") && !strings.HasPrefix(tty, "tty") {
		return ""
	}
	return tty
}

func previousLogin(user, tty string) string {
	output, err := exec.Command(lastBinary, "--time-format", "iso", "-i", "-w", "-n", "2", user).Output()
	if err != nil {
		return ""
	}

	skipped := false
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != user {
			continue
		}
		if !skipped && fields[1] == tty && strings.Contains(line, "still logged in") {
			skipped = true
			continue
		}

		when, err := time.Parse("2006-01-02T15:04:05-07:00", fields[3])
		if err != nil {
			return ""
		}
		stamp := when.In(systemZone()).Format("Mon Jan _2 15:04:05 2006")
		if fields[2] == "0.0.0.0" {
			return stamp + " on console"
		}
		return stamp + " from " + fields[2] + " via ssh"
	}
	return ""
}

type loginSession struct {
	user, tty, since, idle, from string
	pid                          int
}

func loginSessions() []loginSession {
	var sessions []loginSession
	for _, fields := range commandFields(whoBinary, "-u") {
		if len(fields) < 5 {
			continue
		}
		session := loginSession{user: fields[0], tty: fields[1], from: "console"}
		rest := fields[2:]
		if datePattern.MatchString(rest[0]) {
			session.since, rest = rest[0]+" "+rest[1], rest[2:]
		} else if len(rest) >= 3 {
			session.since, rest = strings.Join(rest[:3], " "), rest[3:]
		}
		if len(rest) > 0 {
			session.idle = rest[0]
			if session.idle == "." {
				session.idle = "active"
			}
		}
		if len(rest) > 1 {
			session.pid, _ = strconv.Atoi(rest[1])
		}
		if last := fields[len(fields)-1]; strings.HasPrefix(last, "(") && strings.HasSuffix(last, ")") {
			session.from = strings.Trim(last, "()")
		}
		sessions = append(sessions, session)
	}
	return withoutCLIPtys(sessions)
}

func withoutCLIPtys(sessions []loginSession) []loginSession {
	var kept []loginSession
	owners := map[int]int{}
	for index := range sessions {
		owner, isPty := -1, strings.HasPrefix(sessions[index].tty, "pts/")
		parent, name := processParent(sessions[index].pid)
		for other := range sessions {
			if other == index || !isPty || name != "sudo" || sessions[other].user != sessions[index].user {
				continue
			}
			if sessions[other].pid == parent || sessions[other].pid == sessions[index].pid && !strings.HasPrefix(sessions[other].tty, "pts/") {
				owner = other
			}
		}
		if owner >= 0 {
			owners[owner] = index
			continue
		}
		kept = append(kept, sessions[index])
	}
	for position, session := range kept {
		for owner, pty := range owners {
			if sessions[owner] == session {
				kept[position].idle = sessions[pty].idle
			}
		}
	}
	return kept
}
