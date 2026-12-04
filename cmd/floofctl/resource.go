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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

var (
	procStatFile    = "/proc/stat"
	memInfoFile     = "/proc/meminfo"
	loadAverageFile = "/proc/loadavg"
	cpuSampleTime   = 300 * time.Millisecond
)

var (
	ansiCodes   = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	heapUsage   = regexp.MustCompile(`total: ([\d.]+)([KMGT]?),\s*used: ([\d.]+)([KMGT]?)`)
	unitFactors = map[string]float64{"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
)

type vppThread struct {
	name string
	cpu  int
}

func vppThreads(output string) []vppThread {
	var threads []vppThread
	column := -1
	for _, line := range strings.Split(ansiCodes.ReplaceAllString(output, ""), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "ID" {
			for index, field := range fields {
				if field == "CPU" || field == "lcore" {
					column = index
				}
			}
			continue
		}
		if column < 0 || len(fields) <= column || !strings.HasPrefix(fields[1], "vpp_") {
			continue
		}
		if cpu, err := strconv.Atoi(fields[column]); err == nil {
			threads = append(threads, vppThread{name: fields[1], cpu: cpu})
		}
	}
	return threads
}

func coreTimes() map[int][2]float64 {
	times := map[int][2]float64{}
	data, _ := os.ReadFile(procStatFile)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "cpu") || fields[0] == "cpu" {
			continue
		}
		core, err := strconv.Atoi(strings.TrimPrefix(fields[0], "cpu"))
		if err != nil {
			continue
		}
		var total, idle float64
		for index, field := range fields[1:] {
			value, _ := strconv.ParseFloat(field, 64)
			total += value
			if index == 3 || index == 4 {
				idle += value
			}
		}
		times[core] = [2]float64{total, idle}
	}
	return times
}

func coreList(cores []int) string {
	sort.Ints(cores)
	var parts []string
	for start := 0; start < len(cores); {
		end := start
		for end+1 < len(cores) && cores[end+1] == cores[end]+1 {
			end++
		}
		if end > start {
			parts = append(parts, fmt.Sprintf("%d-%d", cores[start], cores[end]))
		} else {
			parts = append(parts, strconv.Itoa(cores[start]))
		}
		start = end + 1
	}
	return strings.Join(parts, ",")
}

func percent(part, whole float64) string {
	if whole <= 0 {
		return "0%"
	}
	return fmt.Sprintf("%.0f%%", part/whole*100)
}

func readMemInfo() map[string]float64 {
	memory := map[string]float64{}
	data, _ := os.ReadFile(memInfoFile)
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 {
			value, _ := strconv.ParseFloat(fields[1], 64)
			if len(fields) >= 3 && fields[2] == "kB" {
				value *= 1024
			}
			memory[strings.TrimSuffix(fields[0], ":")] = value
		}
	}
	return memory
}

func vppBuffers(output string) (float64, float64) {
	var total, used float64
	columns := map[string]int{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "Pool" {
			header := strings.NewReplacer("Pool Name", "Pool", "Data Size", "DataSize").Replace(line)
			for index, field := range strings.Fields(header) {
				columns[field] = index
			}
			continue
		}
		totalColumn, hasTotal := columns["Total"]
		usedColumn, hasUsed := columns["Used"]
		if !hasTotal || !hasUsed || len(fields) <= max(totalColumn, usedColumn) {
			continue
		}
		poolTotal, totalErr := strconv.ParseFloat(fields[totalColumn], 64)
		poolUsed, usedErr := strconv.ParseFloat(fields[usedColumn], 64)
		if totalErr == nil && usedErr == nil {
			total += poolTotal
			used += poolUsed
		}
	}
	return total, used
}

func showResource() {
	threads := vppThreads(vppctl("show", "threads"))
	dataplaneCores := map[int]bool{}
	var workerCores []int
	mainCore := -1
	for _, thread := range threads {
		if thread.name == "vpp_main" {
			mainCore = thread.cpu
			continue
		}
		dataplaneCores[thread.cpu] = true
		workerCores = append(workerCores, thread.cpu)
	}

	before := coreTimes()
	time.Sleep(cpuSampleTime)
	after := coreTimes()
	var controlCores []int
	var busy, elapsed float64
	for core, sample := range after {
		if dataplaneCores[core] {
			continue
		}
		controlCores = append(controlCores, core)
		busy += (sample[0] - before[core][0]) - (sample[1] - before[core][1])
		elapsed += sample[0] - before[core][0]
	}

	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	row := func(label, value string) { fmt.Fprintf(table, "  %s\t%s\n", label, value) }

	fmt.Fprintln(table, "Control plane")
	if len(controlCores) > 0 {
		row("CPU usage", fmt.Sprintf("%s (%s %s)", percent(busy, elapsed), plural(len(controlCores), "core", "cores"), coreList(controlCores)))
	}
	if data, err := os.ReadFile(loadAverageFile); err == nil {
		if fields := strings.Fields(string(data)); len(fields) >= 3 {
			row("Load average", fmt.Sprintf("%s, %s, %s (1, 5, 15 minutes)", fields[0], fields[1], fields[2]))
		}
	}
	memory := readMemInfo()
	if total := memory["MemTotal"]; total > 0 {
		used := total - memory["MemAvailable"]
		row("Memory", fmt.Sprintf("%s used of %s (%s), %s available", binarySize(used), binarySize(total), percent(used, total), binarySize(memory["MemAvailable"])))
	}
	if rows := strings.Split(commandOutput("df", "-B1", "/"), "\n"); len(rows) >= 2 {
		if fields := strings.Fields(rows[1]); len(fields) >= 4 {
			size, _ := strconv.ParseFloat(fields[1], 64)
			used, _ := strconv.ParseFloat(fields[2], 64)
			row("Root filesystem", fmt.Sprintf("%s used of %s (%s)", binarySize(used), binarySize(size), percent(used, size)))
		}
	}
	table.Flush()

	fmt.Fprintln(table, "\nDataplane (VPP)")
	if len(threads) == 0 {
		row("State", "VPP is not running")
		table.Flush()
		printWithPager(out.String())
		return
	}
	if mainCore >= 0 {
		row("Main thread", fmt.Sprintf("core %d", mainCore))
	}
	if len(workerCores) > 0 {
		row("Workers", fmt.Sprintf("%d on %s %s, polling at 100%%", len(workerCores), plural(len(workerCores), "core", "cores"), coreList(workerCores)))
	}
	if match := heapUsage.FindStringSubmatch(vppctl("show", "memory", "main-heap")); match != nil {
		total, _ := strconv.ParseFloat(match[1], 64)
		used, _ := strconv.ParseFloat(match[3], 64)
		total, used = total*unitFactors[match[2]], used*unitFactors[match[4]]
		row("Main heap", fmt.Sprintf("%s used of %s (%s)", binarySize(used), binarySize(total), percent(used, total)))
	}
	if total, used := vppBuffers(vppctl("show", "buffers")); total > 0 {
		row("Buffers", fmt.Sprintf("%.0f used of %.0f (%s)", used, total, percent(used, total)))
	}
	if pages := memory["HugePages_Total"]; pages > 0 {
		size := memory["Hugepagesize"]
		used := (pages - memory["HugePages_Free"]) * size
		row("Hugepages", fmt.Sprintf("%s used of %s (%s pages, %s)", binarySize(used), binarySize(pages*size), binarySize(size), percent(used, pages*size)))
	}
	up, total := 0, 0
	for _, counters := range parseInterfaceCounters(vppctl("show", "interface")) {
		if counters.name == "local0" {
			continue
		}
		total++
		if counters.enabled {
			up++
		}
	}
	row("Interfaces", fmt.Sprintf("%d up of %d", up, total))
	table.Flush()

	printWithPager(out.String())
}
