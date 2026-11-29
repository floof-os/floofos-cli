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
	"os/exec"
	"regexp"
	"strings"

	"github.com/floof-os/floofos-cli/internal/routing"
)

var datePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

type bmpSession struct {
	state   string
	since   string
	err     string
	details map[string]string
}

func parseBMPProtocols(output string) map[string]*bmpSession {
	sessions := map[string]*bmpSession{}
	var current *bmpSession

	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 4 && strings.HasPrefix(fields[0], "floofos_bmp_") && fields[1] == "BMP":
			rest := fields[4:]
			current = &bmpSession{state: "Down", details: map[string]string{}}
			if len(rest) >= 2 && datePattern.MatchString(rest[0]) && strings.Contains(rest[1], ":") {
				current.since, rest = rest[0]+" "+rest[1], rest[2:]
			} else if len(rest) > 0 {
				current.since, rest = rest[0], rest[1:]
			}
			info := strings.Join(rest, " ")
			if state, message, found := strings.Cut(info, "Error:"); found {
				info, current.err = state, strings.TrimSpace(message)
			}
			if state := strings.TrimSpace(info); state != "" {
				current.state = state
			}
			sessions[strings.TrimPrefix(fields[0], "floofos_bmp_")] = current
		case current != nil && strings.HasPrefix(line, " ") && strings.Contains(line, ":"):
			key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
			current.details[key] = strings.TrimSpace(value)
		case strings.TrimSpace(line) == "":
			current = nil
		}
	}

	return sessions
}

func bmpSessions() (map[string]*bmpSession, error) {
	output, err := exec.Command("ip", "netns", "exec", "dataplane", "birdc", "show", "protocols", "all", `"floofos_bmp_*"`).CombinedOutput()
	if err != nil {
		return nil, err
	}
	return parseBMPProtocols(string(output)), nil
}

func bmpState(session *bmpSession) string {
	if session == nil {
		return "Not running"
	}
	return session.state
}

func bmpStreams(station *routing.BMPStation) string {
	var streams []string
	for _, stream := range []string{"pre-policy", "post-policy"} {
		if station.Monitors(stream) {
			streams = append(streams, stream)
		}
	}
	return strings.Join(streams, ", ")
}

func bmpTable(stations []*routing.BMPStation, sessions map[string]*bmpSession) string {
	rows := [][]string{{"Station", "Address", "Port", "State", "Since", "Session TX", "Total TX"}}
	for _, station := range stations {
		session := sessions[station.Name]
		since, sessionTX, totalTX := "-", "-", "-"
		if session != nil {
			since = valueOrDash(session.since)
			sessionTX = valueOrDash(session.details["Session TX"])
			totalTX = valueOrDash(session.details["Total TX"])
		}
		rows = append(rows, []string{station.Name, station.Options["address"], station.Options["port"], bmpState(session), since, sessionTX, totalTX})
	}
	return formatColumns(rows)
}

func bmpDetail(station *routing.BMPStation, session *bmpSession) string {
	var out strings.Builder
	line := func(label, value string) {
		if value != "" {
			out.WriteString(fmt.Sprintf("  %-15s %s\n", label+":", value))
		}
	}

	out.WriteString("Station: " + station.Name + "\n")
	state := bmpState(session)
	if session != nil && session.since != "" {
		state += ", since " + session.since
	}
	line("State", state)
	line("Address", station.Options["address"]+" port "+station.Options["port"])
	line("Local address", station.Options["local-address"])
	line("Monitoring", bmpStreams(station))
	if session != nil {
		line("Pending TX", session.details["Pending TX"])
		line("Session TX", session.details["Session TX"])
		line("Total TX", session.details["Total TX"])
		line("Last error", session.err)
	}
	return out.String()
}

func bmpSummary(stations []*routing.BMPStation, sessions map[string]*bmpSession) string {
	var parts []string
	for _, station := range stations {
		parts = append(parts, station.Name+" "+bmpState(sessions[station.Name]))
	}
	return strings.Join(parts, ", ")
}

func showBGPBMP(args []string) {
	if len(args) > 1 {
		fmt.Printf("unknown input `%s?'\n", args[1])
		return
	}

	stations := runningRoutingConfig().BMPStations()
	if len(args) == 1 {
		var selected []*routing.BMPStation
		for _, station := range stations {
			if station.Name == args[0] {
				selected = append(selected, station)
			}
		}
		if len(selected) == 0 {
			fmt.Printf("error: BMP station %s is not configured\n", args[0])
			return
		}
		stations = selected
	}

	if len(stations) == 0 {
		fmt.Println("No BMP stations configured")
		return
	}

	sessions, err := bmpSessions()
	if err != nil {
		fmt.Printf("error: BIRD is not reachable: %v\n", err)
		return
	}

	if len(args) == 1 {
		fmt.Print(bmpDetail(stations[0], sessions[stations[0].Name]))
		return
	}
	fmt.Print(bmpTable(stations, sessions))
}

func valueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func formatColumns(rows [][]string) string {
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for index, cell := range row {
			if len(cell) > widths[index] {
				widths[index] = len(cell)
			}
		}
	}

	var out strings.Builder
	for _, row := range rows {
		var line strings.Builder
		for index, cell := range row {
			if index == len(row)-1 {
				line.WriteString(cell)
				break
			}
			line.WriteString(fmt.Sprintf("%-*s  ", widths[index], cell))
		}
		out.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return out.String()
}
