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
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/term"
)

var pingBinary = "ping"

type pingRequest struct {
	target, address string
	family          string
	count           int
	size, ttl, tos  int
	wait            int
	interval        string
	source, device  string
	rapid, noFrag   bool
}

var pingRanges = map[string][2]int{
	"count": {1, 2000000000},
	"size":  {0, 65468},
	"ttl":   {1, 255},
	"tos":   {0, 255},
	"wait":  {1, 60},
}

var pingOptionHelp = [][2]string{
	{"count", "Number of pings to send (default: until Ctrl+C)"},
	{"do-not-fragment", "Set the don't fragment bit"},
	{"inet", "Use IPv4 (also: ipv4)"},
	{"inet6", "Use IPv6 (also: ipv6)"},
	{"interface", "Send the pings out of this interface"},
	{"interval", "Seconds between pings (default: 1)"},
	{"rapid", "Send 5 pings quickly and print ! for each reply"},
	{"size", "Payload size in bytes (default: 56)"},
	{"source", "Source address of the pings"},
	{"tos", "IP type of service or IPv6 traffic class (0-255)"},
	{"ttl", "IP time-to-live or IPv6 hop limit (1-255)"},
	{"wait", "Seconds to wait for each reply (1-60)"},
}

func parsePing(args []string) (pingRequest, string) {
	request := pingRequest{size: -1, ttl: -1, tos: -1}
	for index := 1; index < len(args); index++ {
		word := args[index]
		switch word {
		case "inet", "ipv4":
			request.family = "inet"
			continue
		case "inet6", "ipv6":
			request.family = "inet6"
			continue
		case "rapid":
			request.rapid = true
			continue
		case "do-not-fragment":
			request.noFrag = true
			continue
		case "count", "size", "ttl", "tos", "wait", "interval", "source", "interface":
			if index+1 >= len(args) {
				return request, fmt.Sprintf("error: missing value after %s", word)
			}
			index++
			if problem := request.option(word, args[index]); problem != "" {
				return request, problem
			}
			continue
		}
		if request.target != "" {
			return request, fmt.Sprintf("unknown input `%s?'", word)
		}
		request.target = word
	}

	switch {
	case request.target == "":
		return request, "error: missing destination"
	case request.source != "" && request.device != "":
		return request, "error: use either source or interface, not both"
	}
	return request, ""
}

func (request *pingRequest) option(name, value string) string {
	switch name {
	case "source":
		if address, err := netip.ParseAddr(value); err != nil || address.Zone() != "" {
			return fmt.Sprintf("error: invalid source address '%s'", value)
		}
		request.source = value
	case "interface":
		request.device = value
	case "interval":
		seconds, err := strconv.ParseFloat(value, 64)
		if err != nil || seconds < 0.01 || seconds > 10000 {
			return fmt.Sprintf("error: invalid interval '%s' (0.01-10000 seconds)", value)
		}
		request.interval = value
	default:
		limits := pingRanges[name]
		number, err := strconv.Atoi(value)
		if err != nil || number < limits[0] || number > limits[1] {
			return fmt.Sprintf("error: invalid %s '%s' (%d-%d)", name, value, limits[0], limits[1])
		}
		switch name {
		case "count":
			request.count = number
		case "size":
			request.size = number
		case "ttl":
			request.ttl = number
		case "tos":
			request.tos = number
		case "wait":
			request.wait = number
		}
	}
	return ""
}

func (request *pingRequest) resolve() string {
	if address, err := netip.ParseAddr(request.target); err == nil {
		if request.family == "inet" && !address.Unmap().Is4() || request.family == "inet6" && address.Unmap().Is4() {
			return fmt.Sprintf("error: %s is not an %s address", request.target, familyName(request.family))
		}
		request.address = address.String()
		return ""
	}

	addresses, err := lookupHost(request.target)
	if err != nil {
		problem := fmt.Sprintf("error: cannot resolve %s: %v", request.target, err)
		if len(nameServers()) == 0 {
			problem += "\nno name server is configured, add one with 'set system name-server <IP>'"
		}
		return problem
	}
	families := map[string][]bool{"inet": {true}, "inet6": {false}, "": {true, false}}[request.family]
	for _, wantIPv4 := range families {
		for _, address := range addresses {
			if (address.To4() != nil) == wantIPv4 {
				request.address = address.String()
				return ""
			}
		}
	}
	return fmt.Sprintf("error: %s has no %s address", request.target, familyName(request.family))
}

func familyName(family string) string {
	if family == "inet6" {
		return "IPv6"
	}
	return "IPv4"
}

func (request pingRequest) arguments() []string {
	arguments := []string{"-n"}
	if strings.Contains(request.address, ":") {
		arguments = append(arguments, "-6")
	} else {
		arguments = append(arguments, "-4")
	}
	if !request.rapid {
		arguments = append(arguments, "-O")
	}

	count, interval := request.count, request.interval
	if request.rapid {
		if count == 0 {
			count = 5
		}
		if interval == "" {
			interval = "0.2"
		}
	}
	if count > 0 {
		arguments = append(arguments, "-c", strconv.Itoa(count))
	}
	if interval != "" {
		arguments = append(arguments, "-i", interval)
	}
	if request.size >= 0 {
		arguments = append(arguments, "-s", strconv.Itoa(request.size))
	}
	if request.ttl >= 0 {
		arguments = append(arguments, "-t", strconv.Itoa(request.ttl))
	}
	if request.tos >= 0 {
		arguments = append(arguments, "-Q", strconv.Itoa(request.tos))
	}
	if request.wait > 0 {
		arguments = append(arguments, "-W", strconv.Itoa(request.wait))
	}
	if request.noFrag {
		arguments = append(arguments, "-M", "do")
	}
	if request.source != "" {
		arguments = append(arguments, "-I", request.source)
	}
	if request.device != "" {
		arguments = append(arguments, "-I", request.device)
	}
	return append(arguments, request.address)
}

var (
	pingHeader     = regexp.MustCompile(`^PING \S+? ?\(\S+?\):? (\d+)(\(\d+\))? (data )?bytes`)
	pingTimeout    = regexp.MustCompile(`^no answer yet for icmp_seq=(\d+)`)
	pingError      = regexp.MustCompile(`^From (\S+?):? icmp_seq=(\d+) (.+)$`)
	pingStatistics = regexp.MustCompile(`^(\d+) packets transmitted, (\d+) received`)
	pingLoss       = regexp.MustCompile(`([\d.]+)% packet loss`)
	pingDuplicates = regexp.MustCompile(`\+(\d+) duplicates`)
	pingRoundTrip  = regexp.MustCompile(`^rtt min/avg/max/mdev = (\S+) ms`)
)

type pingOutput struct {
	request  pingRequest
	failed   map[string]bool
	dots     int
	header   string
	received int
}

func (output *pingOutput) format(line string) string {
	line = strings.TrimRight(line, "\r\n")
	rapid := output.request.rapid

	if match := pingHeader.FindStringSubmatch(line); match != nil {
		return fmt.Sprintf("PING %s (%s): %s data bytes\n", output.request.target, output.request.address, match[1])
	}
	if match := pingTimeout.FindStringSubmatch(line); match != nil {
		if output.failed[match[1]] {
			return ""
		}
		return fmt.Sprintf("Request timeout for icmp_seq %s\n", match[1])
	}
	if match := pingError.FindStringSubmatch(line); match != nil {
		output.failed[match[2]] = true
		if rapid {
			output.dots++
			return "."
		}
		return fmt.Sprintf("From %s: icmp_seq=%s %s\n", match[1], match[2], match[3])
	}
	if strings.Contains(line, " bytes from ") && strings.Contains(line, "icmp_seq=") {
		if rapid {
			return "!"
		}
		return line + "\n"
	}
	if strings.HasPrefix(line, "--- ") && strings.HasSuffix(line, " ping statistics ---") {
		output.header = fmt.Sprintf("--- %s ping statistics ---\n", output.request.target)
		return ""
	}
	if match := pingStatistics.FindStringSubmatch(line); match != nil {
		transmitted, _ := strconv.Atoi(match[1])
		output.received, _ = strconv.Atoi(match[2])
		summary := fmt.Sprintf("%d packets transmitted, %d packets received, ", transmitted, output.received)
		if duplicates := pingDuplicates.FindStringSubmatch(line); duplicates != nil {
			summary += "+" + duplicates[1] + " duplicates, "
		}
		loss := "100"
		if match := pingLoss.FindStringSubmatch(line); match != nil {
			if percent, err := strconv.ParseFloat(match[1], 64); err == nil {
				loss = strconv.FormatFloat(percent, 'f', 0, 64)
			}
		}
		lead := "\n"
		if rapid {
			lead = strings.Repeat(".", max(transmitted-output.received-output.dots, 0)) + "\n"
		}
		return lead + output.header + summary + loss + "% packet loss\n"
	}
	if match := pingRoundTrip.FindStringSubmatch(line); match != nil {
		return "round-trip min/avg/max/stddev = " + match[1] + " ms\n"
	}
	if strings.HasPrefix(line, "pipe ") || strings.TrimSpace(line) == "" {
		return ""
	}
	if message, found := strings.CutPrefix(line, "ping: connect: "); found {
		return "ping: " + message + "\n"
	}
	return line + "\n"
}

func executePing(args []string) {
	request, problem := parsePing(args)
	if problem == "" {
		problem = request.resolve()
	}
	if problem != "" {
		fmt.Println(problem)
		if problem == "error: missing destination" {
			fmt.Println("Usage: ping <address | hostname> [count <N>] [source <IP>] [size <N>] [rapid] ...")
			fmt.Println("Type 'ping ?' for help")
		}
		lastCommandFailed = true
		return
	}
	if request.count == 0 && !request.rapid && !term.IsTerminal(int(os.Stdin.Fd())) {
		request.count = 5
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		fmt.Printf("error: %v\n", err)
		return
	}
	command := exec.Command(pingBinary, request.arguments()...)
	command.Stdout, command.Stderr = writer, writer
	if err := command.Start(); err != nil {
		writer.Close()
		reader.Close()
		fmt.Printf("error: cannot run ping: %v\n", err)
		lastCommandFailed = true
		return
	}
	writer.Close()

	output := &pingOutput{request: request, failed: map[string]bool{}}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		fmt.Print(output.format(scanner.Text()))
	}
	reader.Close()
	command.Wait()

	if output.received == 0 {
		lastCommandFailed = true
	}
}

func showPingHelp(args []string) {
	request, _ := parsePing(args)
	if request.target == "" {
		helpRow("<host>", "IP address or host name to ping")
		return
	}
	helpRow("<cr>", "Ping until Ctrl+C, then print the statistics")
	for _, option := range pingOptionHelp {
		helpRow(option[0], option[1])
	}
}

func pingCompletions(typed []string) []string {
	used := map[string]bool{}
	for _, word := range typed {
		used[word] = true
	}
	if len(typed) > 0 {
		if _, takesValue := pingRanges[typed[len(typed)-1]]; takesValue || typed[len(typed)-1] == "interval" || typed[len(typed)-1] == "source" {
			return nil
		}
		if typed[len(typed)-1] == "interface" {
			return vppInterfaceNames()
		}
	}
	var options []string
	for _, option := range pingOptionHelp {
		if !used[option[0]] {
			options = append(options, option[0])
		}
	}
	return options
}
