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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

type interfaceCounters struct {
	name     string
	enabled  bool
	mtu      string
	counters map[string]uint64
}

type interfaceHardware struct {
	link   string
	speed  string
	mac    string
	xstats map[string]uint64
}

type trafficSample struct {
	at         time.Time
	interfaces map[string]*interfaceCounters
}

var vppctl = func(args ...string) string {
	output, _ := exec.Command("vppctl", args...).CombinedOutput()
	return string(output)
}

func parseInterfaceCounters(output string) map[string]*interfaceCounters {
	interfaces := map[string]*interfaceCounters{}
	var current *interfaceCounters

	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		var counter []string
		switch {
		case !strings.HasPrefix(line, " ") && len(fields) >= 4 && fields[0] != "Name":
			if _, err := strconv.Atoi(fields[1]); err != nil {
				current = nil
				continue
			}
			mtu, _, _ := strings.Cut(fields[3], "/")
			current = &interfaceCounters{name: fields[0], enabled: fields[2] == "up", mtu: mtu, counters: map[string]uint64{}}
			interfaces[current.name] = current
			counter = fields[4:]
		case current != nil && strings.HasPrefix(line, " "):
			counter = fields
		}

		if len(counter) >= 2 {
			if value, err := strconv.ParseUint(counter[len(counter)-1], 10, 64); err == nil {
				current.counters[strings.Join(counter[:len(counter)-1], " ")] = value
			}
		}
	}
	return interfaces
}

func parseHardware(output string) map[string]*interfaceHardware {
	hardware := map[string]*interfaceHardware{}
	var current *interfaceHardware
	inStats := false

	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		trimmed := strings.TrimSpace(line)
		switch {
		case len(fields) == 0:
		case !strings.HasPrefix(line, " ") && len(fields) >= 3 && fields[0] != "Name":
			current = &interfaceHardware{link: fields[2], xstats: map[string]uint64{}}
			hardware[fields[0]] = current
			inStats = false
		case current == nil:
		case strings.HasPrefix(trimmed, "Link speed:"):
			current.speed = strings.TrimSpace(strings.TrimPrefix(trimmed, "Link speed:"))
		case strings.HasPrefix(trimmed, "Ethernet address "):
			current.mac = strings.TrimPrefix(trimmed, "Ethernet address ")
		case trimmed == "extended stats:":
			inStats = true
		case inStats && len(fields) == 2:
			if value, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				current.xstats[fields[0]] = value
			}
		default:
			inStats = false
		}
	}
	return hardware
}

func lcpTaps() map[string]bool {
	taps := map[string]bool{}
	for _, line := range strings.Split(vppctl("show", "lcp"), "\n") {
		if fields := strings.Fields(line); len(fields) >= 4 && fields[0] == "itf-pair:" {
			taps[fields[3]] = true
		}
	}
	return taps
}

func trafficInterfaceNames() []string {
	hidden := lcpTaps()
	var names []string
	for name := range parseInterfaceCounters(vppctl("show", "interface")) {
		if name != "local0" && !hidden[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func rateText(bitsPerSecond float64) string {
	value, unit := formatTraffic(bitsPerSecond)
	if unit == "bps" {
		return fmt.Sprintf("%.0f bps", value)
	}
	return fmt.Sprintf("%.2f %s", value, unit)
}

func perSecond(current, previous *interfaceCounters, counter string, elapsed float64) float64 {
	if previous == nil || elapsed <= 0 || current.counters[counter] < previous.counters[counter] {
		return 0
	}
	return float64(current.counters[counter]-previous.counters[counter]) / elapsed
}

func delta(current, baseline *interfaceCounters, counter string) uint64 {
	if baseline == nil || current.counters[counter] < baseline.counters[counter] {
		return 0
	}
	return current.counters[counter] - baseline.counters[counter]
}

func errorTotal(counters *interfaceCounters) uint64 {
	return counters.counters["rx-error"] + counters.counters["tx-error"]
}

func crcErrors(hardware *interfaceHardware) (uint64, bool) {
	var total uint64
	found := false
	for name, value := range hardware.xstats {
		if strings.Contains(name, "crc") {
			total += value
			found = true
		}
	}
	return total, found
}

func trafficOverview(names []string, current, previous, baseline trafficSample, hardware map[string]*interfaceHardware) []string {
	elapsed := current.at.Sub(previous.at).Seconds()
	rows := [][]string{{"Interface", "Link", "Input bps", "Input pps", "Output bps", "Output pps", "Errors", "Drops"}}
	for _, name := range names {
		now := current.interfaces[name]
		if now == nil {
			continue
		}
		before, start := previous.interfaces[name], baseline.interfaces[name]
		link := "down"
		if info := hardware[name]; info != nil {
			link = info.link
		}
		if !now.enabled {
			link = "disabled"
		}
		errors := uint64(0)
		if start != nil && errorTotal(now) >= errorTotal(start) {
			errors = errorTotal(now) - errorTotal(start)
		}
		rows = append(rows, []string{
			name, link,
			rateText(perSecond(now, before, "rx bytes", elapsed) * 8),
			fmt.Sprintf("%.0f", perSecond(now, before, "rx packets", elapsed)),
			rateText(perSecond(now, before, "tx bytes", elapsed) * 8),
			fmt.Sprintf("%.0f", perSecond(now, before, "tx packets", elapsed)),
			strconv.FormatUint(errors, 10),
			strconv.FormatUint(delta(now, start, "drops"), 10),
		})
	}
	return strings.Split(strings.TrimRight(formatColumns(rows), "\n"), "\n")
}

func trafficDetail(name string, current, previous, baseline trafficSample, hardware, start *interfaceHardware) []string {
	now := current.interfaces[name]
	if now == nil {
		return []string{"Interface " + name + " is gone"}
	}
	before, first := previous.interfaces[name], baseline.interfaces[name]
	elapsed := current.at.Sub(previous.at).Seconds()

	admin, link := "Disabled", "Down"
	if now.enabled {
		admin = "Enabled"
	}
	speed, mac := "unknown", "-"
	if hardware != nil {
		if hardware.link == "up" {
			link = "Up"
		}
		if hardware.speed != "" {
			speed = hardware.speed
		}
		if hardware.mac != "" {
			mac = hardware.mac
		}
	}

	lines := []string{
		fmt.Sprintf("Interface: %s, %s, Link is %s", name, admin, link),
		fmt.Sprintf("Speed: %s, MTU: %s, MAC: %s", speed, now.mtu, mac),
		fmt.Sprintf("%-26s %16s %16s", "Traffic statistics:", "Total", "Rate"),
	}
	for _, row := range []struct{ label, counter, unit string }{
		{"Input bytes", "rx bytes", "bps"},
		{"Output bytes", "tx bytes", "bps"},
		{"Input packets", "rx packets", "pps"},
		{"Output packets", "tx packets", "pps"},
	} {
		rate := perSecond(now, before, row.counter, elapsed)
		text := fmt.Sprintf("%.0f pps", rate)
		if row.unit == "bps" {
			text = rateText(rate * 8)
		}
		lines = append(lines, fmt.Sprintf("  %-24s %16d %16s", row.label+":", now.counters[row.counter], text))
	}

	lines = append(lines, fmt.Sprintf("%-26s %16s %16s", "Error statistics:", "Total", "Delta"))
	errorRow := func(label string, total, change uint64) {
		lines = append(lines, fmt.Sprintf("  %-24s %16d %16s", label+":", total, "["+strconv.FormatUint(change, 10)+"]"))
	}
	for _, row := range []struct{ label, counter string }{
		{"Input errors", "rx-error"},
		{"Input drops", "drops"},
		{"Input missed", "rx-miss"},
		{"Input no-buffer", "rx-no-buf"},
		{"Output errors", "tx-error"},
		{"Punt to control plane", "punt"},
	} {
		errorRow(row.label, now.counters[row.counter], delta(now, first, row.counter))
	}
	if hardware != nil {
		if crc, found := crcErrors(hardware); found {
			change := uint64(0)
			if start != nil {
				if before, ok := crcErrors(start); ok && crc >= before {
					change = crc - before
				}
			}
			errorRow("CRC errors", crc, change)
		} else {
			lines = append(lines, fmt.Sprintf("  %-24s %16s", "CRC errors:", "not reported by this NIC"))
		}
	}
	return lines
}

func readKeys() (<-chan byte, func()) {
	keys := make(chan byte, 8)
	fd := int(os.Stdin.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		close(keys)
		return keys, func() {}
	}

	tty, err := os.Open("/dev/tty")
	if err != nil || tty.SetReadDeadline(time.Now().Add(time.Hour)) != nil {
		tty = nil
	}
	stop := make(chan struct{})

	go func() {
		defer close(keys)
		buffer := make([]byte, 1)
		for {
			select {
			case <-stop:
				return
			default:
			}

			var count int
			var readErr error
			if tty != nil {
				tty.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				count, readErr = tty.Read(buffer)
				if errors.Is(readErr, os.ErrDeadlineExceeded) {
					continue
				}
			} else {
				count, readErr = os.Stdin.Read(buffer)
			}
			if readErr != nil || count == 0 {
				return
			}

			select {
			case keys <- buffer[0]:
			case <-stop:
				return
			}
		}
	}()

	return keys, func() {
		close(stop)
		if tty != nil {
			tty.SetReadDeadline(time.Now())
			tty.Close()
		}
		term.Restore(fd, state)
	}
}

func runTrafficMonitor(names []string, detail bool) {
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	position := 0

	sample := func() trafficSample {
		args := []string{"show", "interface"}
		if detail {
			args = append(args, names[position])
		}
		return trafficSample{at: time.Now(), interfaces: parseInterfaceCounters(vppctl(args...))}
	}
	hardware := func() map[string]*interfaceHardware {
		if detail {
			return parseHardware(vppctl("show", "hardware-interfaces", names[position]))
		}
		return parseHardware(vppctl("show", "hardware-interfaces", "brief"))
	}

	started := time.Now()
	baseline := sample()
	startHardware := hardware()
	previous := baseline
	time.Sleep(time.Second)

	render := func(current trafficSample, info map[string]*interfaceHardware) []string {
		header := fmt.Sprintf("%-44s Seconds: %-6d Time: %s", "FloofOS "+routerHostname(), int(time.Since(started).Seconds()), systemNow().Format("15:04:05"))
		var body []string
		if detail {
			body = trafficDetail(names[position], current, previous, baseline, info[names[position]], startHardware[names[position]])
		} else {
			body = trafficOverview(names, current, previous, baseline, info)
		}
		footer := "q=quit  c=clear  f=freeze"
		if detail {
			footer += "  n=next interface"
		} else {
			footer += "  (errors and drops since start)"
		}
		return append(append([]string{header}, body...), footer)
	}

	if !interactive {
		current := sample()
		lines := render(current, hardware())
		fmt.Println(strings.Join(lines[1:len(lines)-1], "\n"))
		return
	}

	keys, restore := readKeys()
	defer restore()
	fmt.Print("\033[?25l\033[H\033[2J")
	defer fmt.Print("\033[?25h\r\n")

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	frozen := false

	draw := func() {
		current := sample()
		if !frozen {
			var out strings.Builder
			out.WriteString("\033[H")
			for _, line := range render(current, hardware()) {
				out.WriteString(line + "\033[K\r\n")
			}
			out.WriteString("\033[J")
			fmt.Print(out.String())
		}
		previous = current
	}
	draw()

	for {
		select {
		case key, open := <-keys:
			switch {
			case !open || key == 'q' || key == 'Q' || key == 3 || key == 27:
				return
			case key == 'c' || key == 'C':
				baseline, startHardware, started = sample(), hardware(), time.Now()
			case key == 'f' || key == 'F':
				frozen = !frozen
			case (key == 'n' || key == 'N') && detail:
				position = (position + 1) % len(names)
				baseline, startHardware = sample(), hardware()
				previous = baseline
				fmt.Print("\033[H\033[2J")
			}
		case <-ticker.C:
			draw()
		}
	}
}

func showTraffic(args []string) {
	names := trafficInterfaceNames()
	if len(names) == 0 {
		fmt.Println("error: no dataplane interfaces found, is VPP running?")
		return
	}

	if len(args) == 0 {
		runTrafficMonitor(names, false)
		return
	}

	if len(args) != 2 || args[0] != "interface" {
		fmt.Println("Usage: show traffic [interface <name>]")
		return
	}

	for index, name := range names {
		if name == args[1] {
			runTrafficMonitor(append(names[index:], names[:index]...), true)
			return
		}
	}
	fmt.Printf("error: interface %s not found\n", args[1])
	fmt.Println("Dataplane interfaces: " + strings.Join(names, ", "))
}
