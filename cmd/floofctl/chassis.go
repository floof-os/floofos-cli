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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

var (
	dmidecodeBinary = "dmidecode"
	lspciBinary     = "lspci"
	lsblkBinary     = "lsblk"
	ipmitoolBinary  = "ipmitool"
	sensorsBinary   = "sensors"
	ipmiDevice      = "/dev/ipmi0"
	cpuInfoFile     = "/proc/cpuinfo"
	numaNodeDir     = "/sys/devices/system/node"
	pciDeviceDir    = "/sys/bus/pci/devices"
	vppStartupFile  = "/etc/vpp/startup.conf"
)

var commandOutput = func(name string, args ...string) string {
	output, _ := exec.Command(name, args...).Output()
	return string(output)
}

var unsetDMIValues = map[string]bool{
	"": true, "Not Specified": true, "Not Present": true, "To Be Filled By O.E.M.": true,
	"Default string": true, "System Serial Number": true, "Unknown": true, "None": true,
}

func dmiValue(value string) string {
	value = strings.TrimSpace(value)
	if unsetDMIValues[value] {
		return "-"
	}
	return value
}

func dmiFile(name string) string {
	data, _ := os.ReadFile(filepath.Join(dmiDir, name))
	return dmiValue(string(data))
}

func dmiRecords(output, title string) []map[string]string {
	var records []map[string]string
	var current map[string]string
	for _, line := range strings.Split(output, "\n") {
		switch {
		case strings.TrimSpace(line) == title:
			current = map[string]string{}
			records = append(records, current)
		case current != nil && strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "\t\t"):
			if key, value, found := strings.Cut(strings.TrimSpace(line), ":"); found {
				current[key] = strings.TrimSpace(value)
			}
		case !strings.HasPrefix(line, "\t"):
			current = nil
		}
	}
	return records
}

func lspciRecords(output string) []map[string]string {
	var records []map[string]string
	current := map[string]string{}
	for _, line := range strings.Split(output+"\n", "\n") {
		if strings.TrimSpace(line) == "" {
			if len(current) > 0 {
				records = append(records, current)
			}
			current = map[string]string{}
			continue
		}
		if key, value, found := strings.Cut(line, ":"); found {
			if _, seen := current[key]; !seen {
				current[key] = strings.TrimSpace(value)
			}
		}
	}
	return records
}

var pciCodeSuffix = regexp.MustCompile(`\s*\[[0-9a-f]{4}\]$`)

func pciName(value string) string {
	return pciCodeSuffix.ReplaceAllString(value, "")
}

func normalizePCI(address string) string {
	position := strings.LastIndex(address, ".")
	if position < 0 {
		return address
	}
	function, err := strconv.ParseUint(address[position+1:], 16, 8)
	if err != nil {
		return address
	}
	return fmt.Sprintf("%s.%x", strings.ToLower(address[:position]), function)
}

type vppPort struct {
	name, speed string
}

var vppPCIAddress = regexp.MustCompile(`pci: device \S+ subsystem \S+ address (\S+)`)

func vppPorts(hardware string) map[string]vppPort {
	ports := map[string]vppPort{}
	var current vppPort
	for _, line := range strings.Split(hardware, "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 3 && !strings.HasPrefix(line, " ") && fields[0] != "Name":
			current = vppPort{name: fields[0]}
		case strings.HasPrefix(strings.TrimSpace(line), "Link speed:"):
			current.speed = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Link speed:"))
		}
		if match := vppPCIAddress.FindStringSubmatch(line); match != nil && current.name != "" {
			ports[normalizePCI(match[1])] = current
		}
	}
	return ports
}

var startupDevice = regexp.MustCompile(`^\s*dev\s+([0-9a-fA-F:.]+)\s*\{`)

func startupPortNames(startup string) map[string]string {
	names := map[string]string{}
	device := ""
	for _, line := range strings.Split(startup, "\n") {
		if match := startupDevice.FindStringSubmatch(line); match != nil {
			device = normalizePCI(match[1])
			continue
		}
		fields := strings.Fields(line)
		switch {
		case device != "" && len(fields) == 2 && fields[0] == "name":
			names[device] = fields[1]
		case strings.TrimSpace(line) == "}":
			device = ""
		}
	}
	return names
}

func slotDesignations(dmi string) map[string]string {
	slots := map[string]string{}
	for _, title := range []string{"System Slot Information", "Onboard Device"} {
		for _, record := range dmiRecords(dmi, title) {
			designation := record["Designation"]
			if designation == "" {
				designation = record["Reference Designation"]
			}
			if address := record["Bus Address"]; address != "" && designation != "" {
				slots[pciDevice(normalizePCI(address))] = designation
			}
		}
	}
	return slots
}

func pciDevice(address string) string {
	if position := strings.LastIndex(address, "."); position > 0 {
		return address[:position]
	}
	return address
}

func readNUMA(address string) string {
	data, err := os.ReadFile(filepath.Join(pciDeviceDir, address, "numa_node"))
	if node := strings.TrimSpace(string(data)); err == nil && node != "-1" {
		return node
	}
	return "-"
}

type cpuSummary struct {
	model                   string
	sockets, cores, threads int
	numa                    []string
}

func readCPU() cpuSummary {
	summary := cpuSummary{model: "-"}
	data, _ := os.ReadFile(cpuInfoFile)
	sockets := map[string]bool{}
	coresPerSocket := 0
	for _, line := range strings.Split(string(data), "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "processor":
			summary.threads++
		case "model name":
			summary.model = value
		case "physical id":
			sockets[value] = true
		case "cpu cores":
			coresPerSocket, _ = strconv.Atoi(value)
		}
	}
	summary.sockets = max(len(sockets), 1)
	summary.cores = coresPerSocket * summary.sockets
	if summary.cores == 0 {
		summary.cores = summary.threads
	}

	nodes, _ := filepath.Glob(filepath.Join(numaNodeDir, "node[0-9]*"))
	sort.Slice(nodes, func(i, j int) bool { return numaIndex(nodes[i]) < numaIndex(nodes[j]) })
	for _, node := range nodes {
		cpus, _ := os.ReadFile(filepath.Join(node, "cpulist"))
		summary.numa = append(summary.numa, fmt.Sprintf("%s: %s", filepath.Base(node), strings.TrimSpace(string(cpus))))
	}
	return summary
}

func numaIndex(path string) int {
	index, _ := strconv.Atoi(strings.TrimPrefix(filepath.Base(path), "node"))
	return index
}

func binarySize(bytes float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	unit := 0
	for bytes >= 1024 && unit < len(units)-1 {
		bytes /= 1024
		unit++
	}
	if bytes == float64(int64(bytes)) {
		return fmt.Sprintf("%d %s", int64(bytes), units[unit])
	}
	return fmt.Sprintf("%.1f %s", bytes, units[unit])
}

type disk struct {
	name, model, serial, media string
	size                       float64
}

func readDisks(output string) []disk {
	var listing struct {
		Blockdevices []struct {
			Name   string      `json:"name"`
			Model  *string     `json:"model"`
			Serial *string     `json:"serial"`
			Tran   *string     `json:"tran"`
			Type   string      `json:"type"`
			Size   json.Number `json:"size"`
			Rota   interface{} `json:"rota"`
		} `json:"blockdevices"`
	}
	if json.Unmarshal([]byte(output), &listing) != nil {
		return nil
	}
	var disks []disk
	for _, device := range listing.Blockdevices {
		if device.Type != "disk" {
			continue
		}
		size, _ := device.Size.Float64()
		entry := disk{name: device.Name, model: "-", serial: "-", size: size, media: "HDD"}
		if device.Model != nil {
			entry.model = dmiValue(*device.Model)
		}
		if device.Serial != nil {
			entry.serial = dmiValue(*device.Serial)
		}
		if rotational, ok := device.Rota.(bool); ok && !rotational || device.Rota == "0" {
			entry.media = "SSD"
		}
		if device.Tran != nil && *device.Tran == "nvme" {
			entry.media = "NVMe"
		}
		disks = append(disks, entry)
	}
	return disks
}

func showChassisHardware() {
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	row := func(columns ...string) { fmt.Fprintln(table, "  "+strings.Join(columns, "\t")) }

	fmt.Fprintln(table, "System")
	row("Vendor", dmiFile("sys_vendor"))
	row("Model", dmiFile("product_name"))
	row("Serial number", dmiFile("product_serial"))
	if board := strings.TrimSpace(dmiFile("board_vendor") + " " + dmiFile("board_name")); board != "- -" {
		row("Board", board)
	}
	row("BIOS", fmt.Sprintf("%s %s (%s)", dmiFile("bios_vendor"), dmiFile("bios_version"), dmiFile("bios_date")))
	table.Flush()

	cpu := readCPU()
	fmt.Fprintln(table, "\nCPU")
	row("Model", cpu.model)
	row("Sockets", strconv.Itoa(cpu.sockets))
	row("Cores", fmt.Sprintf("%d (%d threads)", cpu.cores, cpu.threads))
	if len(cpu.numa) > 0 {
		row("NUMA nodes", fmt.Sprintf("%d (%s)", len(cpu.numa), strings.Join(cpu.numa, ", ")))
	}
	table.Flush()

	memory := dmiRecords(commandOutput(dmidecodeBinary, "-t", "17"), "Memory Device")
	fmt.Fprintln(table, "\nMemory")
	fmt.Fprintln(table, "  Slot\tSize\tType\tSpeed\tManufacturer\tPart number")
	installed := 0
	for _, module := range memory {
		size := module["Size"]
		if size == "" || strings.HasPrefix(size, "No Module") || size == "0 B" {
			continue
		}
		installed++
		speed := dmiValue(module["Configured Memory Speed"])
		if speed == "-" {
			speed = dmiValue(module["Speed"])
		}
		row(dmiValue(module["Locator"]), size, dmiValue(module["Type"]), speed, dmiValue(module["Manufacturer"]), dmiValue(module["Part Number"]))
	}
	if installed == 0 {
		row("-", "no memory modules reported by the firmware")
	}
	table.Flush()

	fmt.Fprintln(table, "\nStorage")
	fmt.Fprintln(table, "  Disk\tSize\tType\tModel\tSerial number")
	for _, entry := range readDisks(commandOutput(lsblkBinary, "-J", "-d", "-b", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,SERIAL,TYPE")) {
		row(entry.name, binarySize(entry.size), entry.media, entry.model, entry.serial)
	}
	table.Flush()

	ports := vppPorts(vppctl("show", "hardware-interfaces"))
	startupData, _ := os.ReadFile(vppStartupFile)
	configured := startupPortNames(string(startupData))
	slots := slotDesignations(commandOutput(dmidecodeBinary, "-t", "9", "-t", "41"))
	fmt.Fprintln(table, "\nNetwork")
	fmt.Fprintln(table, "  Interface\tPCI address\tNUMA\tSlot\tDriver\tSpeed\tDevice")
	for _, device := range lspciRecords(commandOutput(lspciBinary, "-Dvmmnnk")) {
		class := device["Class"]
		if !strings.HasSuffix(class, "[0200]") && !strings.HasSuffix(class, "[0280]") && !strings.HasSuffix(class, "[0207]") {
			continue
		}
		address := normalizePCI(device["Slot"])
		port := ports[address]
		if port.name == "" {
			port.name = configured[address]
		}
		slot := slots[pciDevice(address)]
		if slot == "" && device["PhySlot"] != "" {
			slot = "slot " + device["PhySlot"]
		}
		row(dmiValue(port.name), address, readNUMA(address), dmiValue(slot), dmiValue(device["Driver"]), dmiValue(port.speed),
			strings.TrimSpace(pciName(device["Vendor"])+" "+pciName(device["Device"])))
	}
	table.Flush()

	printWithPager(out.String())
}

type sensorReading struct {
	class, item, status, measurement string
}

func ipmiReadings(class, sensorType, output string) []sensorReading {
	var readings []sensorReading
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 5 {
			continue
		}
		status := strings.TrimSpace(fields[2])
		switch status {
		case "ok":
			status = "OK"
		case "ns":
			status = "Absent"
		case "cr", "nr":
			status = "Failed"
		case "nc":
			status = "Warning"
		}
		readings = append(readings, sensorReading{class: class, item: strings.TrimSpace(fields[0]), status: status, measurement: strings.TrimSpace(fields[4])})
	}
	return readings
}

var sensorLine = regexp.MustCompile(`^([^:]+):\s+([+-]?[\d.]+)\s*(°C|RPM)`)

func lmSensorReadings(output string) []sensorReading {
	var readings []sensorReading
	for _, line := range strings.Split(output, "\n") {
		match := sensorLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		class, unit := "Temperature", " degrees C"
		if match[3] == "RPM" {
			class, unit = "Fan", " RPM"
		}
		value := strings.TrimPrefix(match[2], "+")
		if number, err := strconv.ParseFloat(value, 64); err == nil {
			value = strconv.FormatFloat(number, 'f', -1, 64)
		}
		readings = append(readings, sensorReading{class: class, item: strings.TrimSpace(match[1]), status: "OK", measurement: value + unit})
	}
	return readings
}

func environmentReadings() []sensorReading {
	var readings []sensorReading
	if _, err := os.Stat(ipmiDevice); err == nil {
		for _, sensor := range [][2]string{{"Temperature", "Temperature"}, {"Fan", "Fan"}, {"Power", "Power Supply"}} {
			readings = append(readings, ipmiReadings(sensor[0], sensor[1], commandOutput(ipmitoolBinary, "sdr", "type", sensor[1]))...)
		}
	}
	if len(readings) == 0 {
		readings = lmSensorReadings(commandOutput(sensorsBinary))
	}
	return readings
}

func showChassisEnvironment() {
	readings := environmentReadings()
	if len(readings) == 0 {
		fmt.Println("No environment sensors found: no IPMI controller (BMC) and no hardware monitoring chips")
		fmt.Println("Virtual machines have none, on a server check that the BMC (iDRAC, iLO, IPMI) is enabled")
		return
	}
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Class\tItem\tStatus\tMeasurement")
	for _, reading := range readings {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", reading.class, reading.item, reading.status, reading.measurement)
	}
	table.Flush()
	printWithPager(out.String())
}
