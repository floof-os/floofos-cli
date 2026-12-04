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
	"strconv"
	"strings"
	"text/tabwriter"
)

type ospfNeighbor struct {
	id       string
	priority string
	state    string
	dead     string
	iface    string
	address  string
}

type ospfInterface struct {
	name    string
	address string
	kind    string
	area    string
	state   string
	cost    string
	hello   string
	dead    string
}

type bfdSession struct {
	address  string
	iface    string
	state    string
	since    string
	interval string
	timeout  string
}

func birdLines(output string) []string {
	var lines []string
	for _, line := range strings.Split(cleanBIRDOutput(output), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func parseOSPFNeighbors(output string) []ospfNeighbor {
	var neighbors []ospfNeighbor
	for _, line := range birdLines(output) {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 || strings.TrimSpace(fields[0]) == "Router ID" {
			continue
		}
		tail := strings.Fields(fields[4])
		if len(tail) != 2 {
			continue
		}
		neighbors = append(neighbors, ospfNeighbor{
			id:       strings.TrimSpace(fields[0]),
			priority: strings.TrimSpace(fields[1]),
			state:    strings.TrimSpace(fields[2]),
			dead:     strings.TrimSpace(fields[3]),
			iface:    tail[0],
			address:  tail[1],
		})
	}
	return neighbors
}

func parseOSPFInterfaces(output string) []ospfInterface {
	var interfaces []ospfInterface
	var current *ospfInterface

	for _, line := range birdLines(output) {
		switch {
		case strings.HasPrefix(line, "Interface "):
			fields := strings.Fields(line)
			entry := ospfInterface{name: fields[1]}
			if open := strings.Index(line, "("); open >= 0 {
				entry.address = strings.TrimSuffix(line[open+1:], ")")
			}
			interfaces = append(interfaces, entry)
			current = &interfaces[len(interfaces)-1]
		case strings.HasPrefix(line, "Virtual link "):
			fields := strings.Fields(line)
			entry := ospfInterface{name: "vlink " + fields[len(fields)-1], kind: "virtual link"}
			interfaces = append(interfaces, entry)
			current = &interfaces[len(interfaces)-1]
		case strings.HasPrefix(line, "\t") && current != nil:
			key, value, found := strings.Cut(strings.TrimSpace(line), ": ")
			if !found {
				continue
			}
			switch key {
			case "Type":
				current.kind = value
			case "Area", "Transit area":
				current.area = strings.Fields(value)[0]
			case "State":
				current.state = value
			case "Cost":
				current.cost = value
			case "Hello timer":
				current.hello = value
			case "Dead timer":
				current.dead = value
			case "Peer IP":
				current.address = value
			}
		}
	}
	return interfaces
}

func parseOSPFAreaCounts(output string) (int, int) {
	areas, interfaces := 0, 0
	for _, line := range birdLines(output) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Area: "):
			areas++
		case strings.HasPrefix(trimmed, "Number of interfaces:"):
			count, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, "Number of interfaces:")))
			interfaces += count
		}
	}
	return areas, interfaces
}

func parseBFDSessions(output string) []bfdSession {
	var sessions []bfdSession
	for _, line := range birdLines(output) {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] == "IP" {
			continue
		}
		sessions = append(sessions, bfdSession{
			address:  fields[0],
			iface:    fields[1],
			state:    fields[2],
			since:    strings.Join(fields[3:len(fields)-2], " "),
			interval: fields[len(fields)-2],
			timeout:  fields[len(fields)-1],
		})
	}
	return sessions
}

func birdProtocolState(name string) string {
	output, err := executeBIRDRaw("show protocols " + name)
	if err != nil {
		if strings.Contains(output, "No protocols match") {
			return "not configured"
		}
		return "BIRD not running"
	}
	for _, line := range birdLines(output) {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == name {
			state := fields[3]
			if len(fields) >= 6 {
				state += " (" + strings.Join(fields[5:], " ") + ")"
			}
			return state
		}
	}
	return "not configured"
}

func ospfProtocol(family string) (string, string) {
	if family == "ospfv3" {
		return "OSPF6", "OSPFv3"
	}
	return "OSPF4", "OSPFv2"
}

func ospfNeighborTable(neighbors []ospfNeighbor) string {
	var table strings.Builder
	writer := tabwriter.NewWriter(&table, 0, 0, 2, ' ', 0)
	fmt.Fprintln(writer, "Neighbor ID\tPri\tState\tDead\tAddress\tInterface")
	for _, neighbor := range neighbors {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", neighbor.id, neighbor.priority, neighbor.state,
			neighbor.dead, neighbor.address, neighbor.iface)
	}
	writer.Flush()
	return table.String()
}

func ospfConfiguredInterfaces(family string) int {
	count := 0
	for _, statement := range readRoutingStatements() {
		tokens := strings.Fields(statement)
		if len(tokens) == 7 && tokens[1] == "protocols" && tokens[2] == family && tokens[3] == "area" && tokens[5] == "interface" {
			count++
		}
	}
	return count
}

func ospfRouterID(family string) string {
	for _, statement := range readRoutingStatements() {
		tokens := strings.Fields(statement)
		if len(tokens) == 5 && tokens[1] == "protocols" && tokens[2] == family && tokens[3] == "router-id" {
			return tokens[4]
		}
	}
	if value, found := runningRoutingConfig().GlobalValue("set routing-options router-id <IPv4>"); found {
		return value
	}
	return "-"
}

func showOSPFSummary(family string) {
	protocol, title := ospfProtocol(family)

	neighbors := []ospfNeighbor{}
	areas, upInterfaces := 0, 0
	if output, err := executeBIRDRaw("show ospf neighbors " + protocol); err == nil {
		neighbors = parseOSPFNeighbors(output)
	}
	if output, err := executeBIRDRaw("show ospf " + protocol); err == nil {
		areas, upInterfaces = parseOSPFAreaCounts(output)
	}

	full := 0
	for _, neighbor := range neighbors {
		if strings.HasPrefix(neighbor.state, "Full") {
			full++
		}
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("\nOSPF Summary (%s)\n\n", title))
	out.WriteString(fmt.Sprintf("  Router ID:     %s\n", ospfRouterID(family)))
	out.WriteString(fmt.Sprintf("  State:         %s\n", birdProtocolState(protocol)))
	out.WriteString(fmt.Sprintf("  Areas:         %d\n", areas))
	out.WriteString(fmt.Sprintf("  Interfaces:    %d configured, %d up\n", ospfConfiguredInterfaces(family), upInterfaces))
	out.WriteString(fmt.Sprintf("  Neighbors:     %d total, %d full\n", len(neighbors), full))
	out.WriteString("\n")
	out.WriteString(ospfNeighborTable(neighbors))
	printWithPager(out.String())
}

func showOSPFNeighbors(family string, args []string) {
	protocol, title := ospfProtocol(family)
	command := "show ospf neighbors " + protocol
	if len(args) == 1 {
		command += " " + strconv.Quote(args[0])
	}

	neighbors := []ospfNeighbor{}
	if output, err := executeBIRDRaw(command); err == nil {
		neighbors = parseOSPFNeighbors(output)
	}

	printWithPager(fmt.Sprintf("\nOSPF Neighbors (%s)\n\n", title) + ospfNeighborTable(neighbors))
}

func showOSPFInterfaces(family string, args []string) {
	protocol, title := ospfProtocol(family)
	command := "show ospf interface " + protocol
	if len(args) == 1 {
		command += " " + strconv.Quote(args[0])
	}

	interfaces := []ospfInterface{}
	if output, err := executeBIRDRaw(command); err == nil {
		interfaces = parseOSPFInterfaces(output)
	}

	neighbors := map[string]int{}
	if output, err := executeBIRDRaw("show ospf neighbors " + protocol); err == nil {
		for _, neighbor := range parseOSPFNeighbors(output) {
			neighbors[neighbor.iface]++
		}
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("\nOSPF Interfaces (%s)\n\n", title))
	writer := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(writer, "Interface\tArea\tType\tState\tCost\tHello\tDead\tNeighbors\tAddress")
	for _, entry := range interfaces {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", entry.name, entry.area, entry.kind,
			entry.state, entry.cost, entry.hello, entry.dead, neighbors[entry.name], entry.address)
	}
	writer.Flush()
	printWithPager(out.String())
}

func showBIRDPassthrough(command string) {
	output, err := executeBIRDRaw(command)
	if err != nil && strings.TrimSpace(output) == "" {
		fmt.Printf("error: %v\n", err)
		return
	}
	printWithPager(cleanBIRDOutput(output))
}

func validLSADBArguments(args []string) (string, bool) {
	for index := 0; index < len(args); index++ {
		switch args[index] {
		case "global", "link", "self":
		case "area", "type", "lsid", "router":
			if index+1 >= len(args) {
				return "syntax error: incomplete command", false
			}
			index++
		default:
			return fmt.Sprintf("unknown input `%s?'", args[index]), false
		}
	}
	return "", true
}

func showOSPFCommand(family string, args []string) {
	protocol, _ := ospfProtocol(family)

	if len(args) == 0 {
		showOSPFSummary(family)
		return
	}

	switch args[0] {
	case "neighbors":
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return
		}
		showOSPFNeighbors(family, args[1:])
	case "interface":
		if len(args) > 2 {
			fmt.Printf("unknown input `%s?'\n", args[2])
			return
		}
		showOSPFInterfaces(family, args[1:])
	case "state", "topology":
		if len(args) > 2 || len(args) == 2 && args[1] != "all" {
			fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
			return
		}
		showBIRDPassthrough("show ospf " + strings.Join(args, " ") + " " + protocol)
	case "lsadb":
		if message, ok := validLSADBArguments(args[1:]); !ok {
			fmt.Println(message)
			return
		}
		showBIRDPassthrough("show ospf " + strings.Join(args, " ") + " " + protocol)
	case "route":
		if len(args) > 1 {
			fmt.Printf("unknown input `%s?'\n", args[1])
			return
		}
		showBIRDPassthrough("show route protocol " + protocol)
	default:
		fmt.Printf("unknown input `%s?'\n", args[0])
	}
}

func bfdSessionTable(sessions []bfdSession) string {
	var table strings.Builder
	writer := tabwriter.NewWriter(&table, 0, 0, 2, ' ', 0)
	fmt.Fprintln(writer, "Address\tInterface\tState\tSince\tInterval\tTimeout")
	for _, session := range sessions {
		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", session.address, session.iface, session.state,
			session.since, session.interval, session.timeout)
	}
	writer.Flush()
	return table.String()
}

func showBFDCommand(args []string) {
	if len(args) > 1 || len(args) == 1 && args[0] != "sessions" {
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
		return
	}

	sessions := []bfdSession{}
	if output, err := executeBIRDRaw("show bfd sessions floofos_bfd"); err == nil {
		sessions = parseBFDSessions(output)
	}

	up := 0
	for _, session := range sessions {
		if session.state == "Up" {
			up++
		}
	}

	interfaces := map[string]bool{}
	for _, statement := range readRoutingStatements() {
		tokens := strings.Fields(statement)
		if len(tokens) >= 5 && tokens[1] == "protocols" && tokens[2] == "bfd" && tokens[3] == "interface" {
			interfaces[tokens[4]] = true
		}
	}

	var out strings.Builder
	out.WriteString("\nBFD Summary\n\n")
	out.WriteString(fmt.Sprintf("  State:         %s\n", birdProtocolState("floofos_bfd")))
	out.WriteString(fmt.Sprintf("  Interfaces:    %d configured\n", len(interfaces)))
	out.WriteString(fmt.Sprintf("  Sessions:      %d total, %d up, %d down\n", len(sessions), up, len(sessions)-up))
	out.WriteString("\n")
	out.WriteString(bfdSessionTable(sessions))
	printWithPager(out.String())
}

func routingShowProtocol(word string) bool {
	switch word {
	case "bgp", "ospf", "ospfv3", "bfd":
		return true
	}
	return false
}

func showOSPFHelp(args []string) {
	switch {
	case len(args) == 0:
		fmt.Println("  <cr>                                    OSPF summary and neighbors")
		fmt.Println("  interface                               OSPF interfaces")
		fmt.Println("  lsadb                                   OSPF link state database")
		fmt.Println("  neighbors                               OSPF neighbors and adjacency state")
		fmt.Println("  route                                   Routes learned from OSPF")
		fmt.Println("  state                                   OSPF areas from the link state database")
		fmt.Println("  topology                                OSPF topology")
	case len(args) == 1 && (args[0] == "interface" || args[0] == "neighbors"):
		fmt.Println("  <cr>                                    Every interface")
		fmt.Println("  <IFNAME>                                Interface name")
	case len(args) == 2 && (args[0] == "interface" || args[0] == "neighbors"):
		fmt.Println("  <cr>                                    Execute command")
	case len(args) == 1 && (args[0] == "state" || args[0] == "topology"):
		fmt.Println("  <cr>                                    Reachable routers only")
		fmt.Println("  all                                     Include unreachable routers")
	case len(args) == 2 && (args[0] == "state" || args[0] == "topology") && args[1] == "all":
		fmt.Println("  <cr>                                    Execute command")
	case len(args) == 1 && args[0] == "route":
		fmt.Println("  <cr>                                    Execute command")
	case len(args) >= 1 && args[0] == "lsadb":
		if message, ok := validLSADBArguments(args[1:]); !ok && !strings.Contains(message, "incomplete") {
			fmt.Println(message)
			return
		}
		last := ""
		if len(args) > 1 {
			last = args[len(args)-1]
		}
		switch last {
		case "area":
			fmt.Println("  <AREA-ID>                               Area ID")
		case "type":
			fmt.Println("  <INT>                                   LSA type")
		case "lsid":
			fmt.Println("  <ID>                                    Link state ID")
		case "router":
			fmt.Println("  <ROUTER-ID>                             Advertising router")
		default:
			fmt.Println("  <cr>                                    Execute command")
			fmt.Println("  area                                    LSAs of one area")
			fmt.Println("  global                                  AS-wide LSAs")
			fmt.Println("  link                                    Link-local LSAs")
			fmt.Println("  lsid                                    LSAs with this link state ID")
			fmt.Println("  router                                  LSAs from this router")
			fmt.Println("  self                                    LSAs originated by this router")
			fmt.Println("  type                                    LSAs of this type")
		}
	default:
		fmt.Printf("unknown input `%s?'\n", args[len(args)-1])
	}
}
