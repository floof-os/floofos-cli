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
	"bufio"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/floof-os/floofos-cli/internal/routing"
)

var (
	linkLinePattern    = regexp.MustCompile(`^(Deleted )?\d+: ([^:@\s]+)(?:@\S+)?: <([^>]*)>`)
	sshFailPattern     = regexp.MustCompile(`^Failed (password|keyboard-interactive/pam) for (invalid user )?(\S+) from (\S+) port (\d+)`)
	loginFailPattern   = regexp.MustCompile(`^FAILED LOGIN \(\d+\) on '(?:/dev/)?([^']+)'(?: from '([^']+)')? FOR '([^']+)', (.+)$`)
	unitFailPattern    = regexp.MustCompile(`^(\S+)\.service: Failed with result '([^']+)'`)
	bgpProtocolPattern = regexp.MustCompile(`^(.+)_AS(\d+)_v([46])$`)

	eventPollInterval = 2 * time.Second
)

type event struct {
	facility int
	severity int
	tag      string
	message  string
}

func emit(events []event) {
	for _, item := range events {
		logEvent(item.facility, item.severity, item.tag, "%s", item.message)
	}
}

func runEventDaemon() {
	go watchLinks()
	go watchJournal()
	watchRouting()
}

func birdcOutput(args ...string) (string, bool) {
	output, err := exec.Command("ip", append([]string{"netns", "exec", "dataplane", "birdc"}, args...)...).CombinedOutput()
	return string(output), err == nil
}

func linkState(flags string) string {
	set := map[string]bool{}
	for _, flag := range strings.Split(flags, ",") {
		set[flag] = true
	}
	switch {
	case !set["UP"]:
		return "administratively down"
	case !set["LOWER_UP"]:
		return "down"
	}
	return "up"
}

func linkSpeed(name string) string {
	if hardware := parseHardware(vppctl("show", "hardware-interfaces", name))[name]; hardware != nil && hardware.speed != "unknown" {
		return hardware.speed
	}
	return ""
}

type linkTracker map[string]string

func (tracker linkTracker) update(line string) []event {
	match := linkLinePattern.FindStringSubmatch(line)
	if match == nil {
		return nil
	}
	name := match[2]
	if name == "lo" || strings.Contains(name, ".") {
		return nil
	}
	if match[1] != "" {
		delete(tracker, name)
		return nil
	}

	state := linkState(match[3])
	previous, known := tracker[name]
	tracker[name] = state
	if !known || previous == state {
		return nil
	}

	if state == "up" {
		message := "interface " + name + " changed state to up"
		if speed := linkSpeed(name); speed != "" {
			message += ", speed " + speed
		}
		return []event{{facilityUser, severityNotice, "LINK_UP", message}}
	}
	return []event{{facilityUser, severityWarning, "LINK_DOWN", "interface " + name + " changed state to " + state}}
}

func watchLinks() {
	for {
		tracker := linkTracker{}
		if output, err := exec.Command("ip", "-o", "link", "show").Output(); err == nil {
			for _, line := range strings.Split(string(output), "\n") {
				tracker.update(line)
			}
		}

		monitor := exec.Command("ip", "-o", "monitor", "link")
		if stdout, err := monitor.StdoutPipe(); err == nil && monitor.Start() == nil {
			scanner := bufio.NewScanner(stdout)
			for scanner.Scan() {
				emit(tracker.update(scanner.Text()))
			}
			monitor.Wait()
		}
		time.Sleep(5 * time.Second)
	}
}

func journalEvents(identifier, message string) []event {
	switch identifier {
	case "sshd":
		if match := sshFailPattern.FindStringSubmatch(message); match != nil {
			reason := "wrong password"
			if match[2] != "" {
				reason = "invalid user"
			}
			return []event{{facilityAuth, severityWarning, "LOGIN_FAILED", fmt.Sprintf("user %s from %s port %s via ssh, reason %s", match[3], match[4], match[5], reason)}}
		}
	case "login":
		if match := loginFailPattern.FindStringSubmatch(message); match != nil {
			where := fmt.Sprintf("on console (%s)", match[1])
			if match[2] != "" {
				where = fmt.Sprintf("from %s via telnet (%s)", match[2], match[1])
			}
			return []event{{facilityAuth, severityWarning, "LOGIN_FAILED", fmt.Sprintf("user %s %s, reason %s", match[3], where, strings.ToLower(match[4]))}}
		}
	case "systemd":
		if match := unitFailPattern.FindStringSubmatch(message); match != nil {
			return []event{{facilityUser, severityError, "SERVICE_FAILED", fmt.Sprintf("service %s failed (%s)", match[1], match[2])}}
		}
	}
	return nil
}

func watchJournal() {
	for {
		journal := exec.Command("journalctl", "-f", "-n", "0", "-o", "json",
			"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=login", "SYSLOG_IDENTIFIER=systemd")
		if stdout, err := journal.StdoutPipe(); err == nil && journal.Start() == nil {
			scanner := bufio.NewScanner(stdout)
			scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			for scanner.Scan() {
				var entry struct {
					Identifier string          `json:"SYSLOG_IDENTIFIER"`
					Message    json.RawMessage `json:"MESSAGE"`
				}
				var message string
				if json.Unmarshal(scanner.Bytes(), &entry) != nil || json.Unmarshal(entry.Message, &message) != nil {
					continue
				}
				emit(journalEvents(entry.Identifier, message))
			}
			journal.Wait()
		}
		time.Sleep(5 * time.Second)
	}
}

func parseBGPStates(output string) map[string]string {
	states := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "BGP" {
			continue
		}
		rest := fields[4:]
		if len(rest) >= 2 && datePattern.MatchString(rest[0]) && strings.Contains(rest[1], ":") {
			rest = rest[2:]
		} else if len(rest) > 0 {
			rest = rest[1:]
		}
		state := "Down"
		if len(rest) > 0 && fields[3] != "down" {
			state = rest[0]
		}
		states[fields[0]] = state
	}
	return states
}

func ospfNeighborStates(output string) map[string]string {
	states := map[string]string{}
	for _, neighbor := range parseOSPFNeighbors(output) {
		state, _, _ := strings.Cut(neighbor.state, "/")
		states[neighbor.id+" "+neighbor.iface+" "+neighbor.address] = state
	}
	return states
}

func bfdSessionStates(output string) map[string]string {
	states := map[string]string{}
	for _, session := range parseBFDSessions(output) {
		states[session.address+" "+session.iface] = session.state
	}
	return states
}

type stateChange struct {
	key, before, after string
}

func stateChanges(previous, current map[string]string, upState string) []stateChange {
	seen := map[string]bool{}
	var keys []string
	for _, states := range []map[string]string{previous, current} {
		for key := range states {
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	}
	sort.Strings(keys)

	var changes []stateChange
	for _, key := range keys {
		before, known := previous[key]
		if !known {
			before = "Down"
		}
		after, present := current[key]
		if !present {
			after = "Down"
		}
		if (before == upState) != (after == upState) {
			changes = append(changes, stateChange{key, before, after})
		}
	}
	return changes
}

func peerLabel(protocol string, details map[string]string, names map[string]string) string {
	peer, asn, family := protocol, details["Neighbor AS"], ""
	if match := bgpProtocolPattern.FindStringSubmatch(protocol); match != nil {
		peer, asn, family = match[1], match[2], "ipv"+match[3]
		if original, found := names[peer]; found {
			peer = original
		}
	}

	label := "peer " + peer
	if address := details["Neighbor address"]; address != "" {
		label += " " + address
	}
	var extra []string
	if asn != "" {
		extra = append(extra, "AS"+asn)
	}
	if family != "" {
		extra = append(extra, family)
	}
	if len(extra) > 0 {
		label += " (" + strings.Join(extra, ", ") + ")"
	}
	return label
}

func bgpEvents(changes []stateChange, current map[string]string, details func(string) map[string]string, names map[string]string) []event {
	var events []event
	for _, change := range changes {
		info := details(change.key)
		message := fmt.Sprintf("%s %s -> %s", peerLabel(change.key, info, names), change.before, change.after)
		severity := severityNotice
		if change.after != "Established" {
			severity = severityWarning
			if reason := info["Last error"]; reason != "" {
				message += ", reason: " + reason
			} else if _, present := current[change.key]; !present {
				message += ", reason: peer removed from the configuration"
			}
		}
		events = append(events, event{facilityUser, severity, "BGP_STATE_CHANGED", message})
	}
	return events
}

func ospfEvents(changes []stateChange) []event {
	var events []event
	for _, change := range changes {
		fields := strings.Fields(change.key)
		label := "ospf"
		if fields[0] == "OSPF6" {
			label = "ospfv3"
		}
		message := fmt.Sprintf("%s neighbor %s", label, fields[1])
		if len(fields) == 4 {
			message += fmt.Sprintf(" (%s) on %s", fields[3], fields[2])
		}
		severity := severityNotice
		if change.after != "Full" {
			severity = severityWarning
		}
		events = append(events, event{facilityUser, severity, "OSPF_NEIGHBOR_CHANGED", fmt.Sprintf("%s %s -> %s", message, change.before, change.after)})
	}
	return events
}

func bfdEvents(changes []stateChange) []event {
	var events []event
	for _, change := range changes {
		address, iface, _ := strings.Cut(change.key, " ")
		tag, severity := "BFD_SESSION_DOWN", severityWarning
		if change.after == "Up" {
			tag, severity = "BFD_SESSION_UP", severityNotice
		}
		message := "neighbor " + address
		if iface != "" && iface != "---" {
			message += " on " + iface
		}
		events = append(events, event{facilityUser, severity, tag, fmt.Sprintf("%s %s -> %s", message, change.before, change.after)})
	}
	return events
}

func protocolDetails(protocol string) map[string]string {
	details := map[string]string{}
	output, ok := birdcOutput("show", "protocols", "all", protocol)
	if !ok {
		return details
	}
	for _, line := range strings.Split(output, "\n") {
		if key, value, found := strings.Cut(strings.TrimSpace(line), ":"); found && strings.HasPrefix(line, " ") {
			if _, exists := details[key]; !exists {
				details[key] = strings.TrimSpace(value)
			}
		}
	}
	return details
}

func peerNames() map[string]string {
	names := map[string]string{}
	for _, name := range runningRoutingConfig().PeerNames() {
		names[routing.Sanitize(name)] = name
	}
	return names
}

type routingSnapshot struct {
	bgp, ospf, bfd map[string]string
}

func takeRoutingSnapshot(previous routingSnapshot) routingSnapshot {
	snapshot := previous
	if output, ok := birdcOutput("show", "protocols"); ok {
		snapshot.bgp = parseBGPStates(output)
	}

	ospf := map[string]string{}
	for _, protocol := range []string{"OSPF4", "OSPF6"} {
		if output, ok := birdcOutput("show", "ospf", "neighbors", protocol); ok {
			for key, state := range ospfNeighborStates(output) {
				ospf[protocol+" "+key] = state
			}
		}
	}
	snapshot.ospf = ospf

	if output, ok := birdcOutput("show", "bfd", "sessions"); ok {
		snapshot.bfd = bfdSessionStates(output)
	}
	return snapshot
}

func watchRouting() {
	var snapshot routingSnapshot
	seeded := false
	for {
		if !isLoggingBGPEnabled() {
			seeded = false
			time.Sleep(eventPollInterval)
			continue
		}

		current := takeRoutingSnapshot(snapshot)
		if seeded {
			var events []event
			if changes := stateChanges(snapshot.bgp, current.bgp, "Established"); len(changes) > 0 {
				events = bgpEvents(changes, current.bgp, protocolDetails, peerNames())
			}
			events = append(events, ospfEvents(stateChanges(snapshot.ospf, current.ospf, "Full"))...)
			events = append(events, bfdEvents(stateChanges(snapshot.bfd, current.bfd, "Up"))...)
			emit(events)
		}
		snapshot, seeded = current, true
		time.Sleep(eventPollInterval)
	}
}
