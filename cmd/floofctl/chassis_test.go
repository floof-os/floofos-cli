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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const dellSlots = `# dmidecode 3.4
Handle 0x0900, DMI type 9, 17 bytes
System Slot Information
	Designation: PCIe Slot 2
	Type: x16 PCI Express 3 x16
	Current Usage: In Use
	Bus Address: 0000:04:00.0

Handle 0x2900, DMI type 41, 11 bytes
Onboard Device
	Reference Designation: Integrated NIC 1
	Type: Ethernet
	Status: Enabled
	Bus Address: 0000:01:00.0
`

const dellMemory = `Handle 0x1100, DMI type 17, 40 bytes
Memory Device
	Size: 16 GB
	Locator: A1
	Type: DDR4
	Speed: 2400 MT/s
	Manufacturer: 00CE00B300CE
	Part Number: M393A2G40EB1-CRC
	Configured Memory Speed: 2133 MT/s

Handle 0x1101, DMI type 17, 40 bytes
Memory Device
	Size: No Module Installed
	Locator: A2
	Type: Unknown
`

const dellIPMIFans = `Fan1A            | 30h | ok  |  7.1 | 6720 RPM
Fan1B            | 31h | ok  |  7.1 | 6480 RPM
Fan2A            | 32h | ns  |  7.1 | No Reading
`

const coretemp = `coretemp-isa-0000
Adapter: ISA adapter
Package id 0:  +45.0°C  (high = +80.0°C, crit = +100.0°C)
Core 0:        +41.0°C  (high = +80.0°C, crit = +100.0°C)
`

func chassisFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "chassis", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestNetworkCardsAreMatchedToTheirInterfaces(t *testing.T) {
	if ports := vppPorts(chassisFixture(t, "vpp-hardware.txt")); ports["0000:00:12.0"].name != "ge-1-0" || ports["0000:00:12.0"].speed != "unknown" {
		t.Fatalf("VPP prints 0000:00:12.00, the card is 0000:00:12.0: %+v", ports)
	}
	if names := startupPortNames(chassisFixture(t, "startup.conf")); names["0000:00:12.0"] != "ge-1-0" {
		t.Fatalf("startup.conf names the card when VPP is down: %v", names)
	}

	var ethernet map[string]string
	for _, record := range lspciRecords(chassisFixture(t, "lspci.txt")) {
		if strings.HasSuffix(record["Class"], "[0200]") {
			ethernet = record
		}
	}
	if ethernet["Slot"] != "0000:00:12.0" || ethernet["PhySlot"] != "18" || ethernet["Driver"] != "uio_pci_generic" || pciName(ethernet["Device"]) != "Virtio network device" {
		t.Fatalf("lspci record: %v", ethernet)
	}

	slots := slotDesignations(dellSlots)
	if slots["0000:04:00"] != "PCIe Slot 2" || slots["0000:01:00"] != "Integrated NIC 1" {
		t.Fatalf("slot names from the firmware: %v", slots)
	}
}

func TestMemoryAndDisksAreRead(t *testing.T) {
	modules := dmiRecords(chassisFixture(t, "dmi-mem.txt"), "Memory Device")
	if len(modules) != 1 || modules[0]["Size"] != "8 GB" || modules[0]["Locator"] != "DIMM 0" {
		t.Fatalf("QEMU memory: %v", modules)
	}
	if modules := dmiRecords(dellMemory, "Memory Device"); len(modules) != 2 || modules[0]["Configured Memory Speed"] != "2133 MT/s" {
		t.Fatalf("Dell memory: %v", modules)
	}

	disks := readDisks(`{"blockdevices": [
		{"name":"loop0","model":null,"size":993918976,"rota":true,"tran":null,"serial":null,"type":"loop"},
		{"name":"sda","model":"QEMU HARDDISK","size":34359738368,"rota":true,"tran":null,"serial":"drive-scsi0","type":"disk"},
		{"name":"nvme0n1","model":"Samsung SSD 980","size":500107862016,"rota":false,"tran":"nvme","serial":"S64DNX0R","type":"disk"}]}`)
	if len(disks) != 2 || disks[0].name != "sda" || binarySize(disks[0].size) != "32 GiB" || disks[0].media != "HDD" || disks[1].media != "NVMe" {
		t.Fatalf("disks: %+v", disks)
	}
}

func TestEnvironmentReadingsComeFromIPMIOrSensors(t *testing.T) {
	fans := ipmiReadings("Fan", "Fan", dellIPMIFans)
	if len(fans) != 3 || fans[0].measurement != "6720 RPM" || fans[0].status != "OK" || fans[2].status != "Absent" {
		t.Fatalf("IPMI fans: %+v", fans)
	}
	temperatures := lmSensorReadings(coretemp)
	if len(temperatures) != 2 || temperatures[0].item != "Package id 0" || temperatures[0].measurement != "45 degrees C" {
		t.Fatalf("lm-sensors: %+v", temperatures)
	}
}

func TestShowChassisHardware(t *testing.T) {
	scratch := t.TempDir()
	previousDMI, previousCPU, previousNUMA, previousPCI, previousStartup := dmiDir, cpuInfoFile, numaNodeDir, pciDeviceDir, vppStartupFile
	previousCommand, previousVPP := commandOutput, vppctl
	t.Cleanup(func() {
		dmiDir, cpuInfoFile, numaNodeDir, pciDeviceDir, vppStartupFile = previousDMI, previousCPU, previousNUMA, previousPCI, previousStartup
		commandOutput, vppctl = previousCommand, previousVPP
	})

	dmiDir = filepath.Join(scratch, "dmi")
	os.MkdirAll(dmiDir, 0755)
	for name, value := range map[string]string{"sys_vendor": "Dell Inc.", "product_name": "PowerEdge R630", "product_serial": "7XK2Q42", "bios_vendor": "Dell Inc.", "bios_version": "2.17.0", "bios_date": "03/24/2023"} {
		os.WriteFile(filepath.Join(dmiDir, name), []byte(value+"\n"), 0644)
	}
	cpuInfoFile = filepath.Join(scratch, "cpuinfo")
	os.WriteFile(cpuInfoFile, []byte("processor : 0\nmodel name : Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\nphysical id : 0\ncpu cores : 14\n\nprocessor : 1\nphysical id : 1\ncpu cores : 14\n"), 0644)
	numaNodeDir = filepath.Join(scratch, "node")
	for node, cpus := range map[string]string{"node0": "0-13", "node1": "14-27"} {
		os.MkdirAll(filepath.Join(numaNodeDir, node), 0755)
		os.WriteFile(filepath.Join(numaNodeDir, node, "cpulist"), []byte(cpus+"\n"), 0644)
	}
	pciDeviceDir = filepath.Join(scratch, "pci")
	os.MkdirAll(filepath.Join(pciDeviceDir, "0000:00:12.0"), 0755)
	os.WriteFile(filepath.Join(pciDeviceDir, "0000:00:12.0", "numa_node"), []byte("1\n"), 0644)
	vppStartupFile = filepath.Join("testdata", "chassis", "startup.conf")

	commandOutput = func(name string, args ...string) string {
		switch {
		case name == dmidecodeBinary && args[1] == "17":
			return dellMemory
		case name == dmidecodeBinary:
			return dellSlots
		case name == lspciBinary:
			return chassisFixture(t, "lspci.txt")
		case name == lsblkBinary:
			return `{"blockdevices": [{"name":"sda","model":"PERC H730 Mini","size":479559942144,"rota":false,"tran":null,"serial":"0067d3","type":"disk"}]}`
		}
		return ""
	}
	vppctl = func(args ...string) string { return chassisFixture(t, "vpp-hardware.txt") }

	output := captureOutput(showChassisHardware)
	for _, want := range []string{
		"Model          PowerEdge R630",
		"Serial number  7XK2Q42",
		"BIOS           Dell Inc. 2.17.0 (03/24/2023)",
		"Sockets     2",
		"Cores       28 (2 threads)",
		"NUMA nodes  2 (node0: 0-13, node1: 14-27)",
		"A1    16 GB  DDR4  2133 MT/s",
		"sda   446.6 GiB  SSD   PERC H730 Mini",
		"ge-1-0     0000:00:12.0  1     slot 18  uio_pci_generic  unknown  Red Hat, Inc. Virtio network device",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("show chassis hardware is missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "\n  A2 ") {
		t.Fatalf("empty memory slots must not be listed:\n%s", output)
	}
}

func TestShowChassisEnvironmentOnAVirtualMachine(t *testing.T) {
	previousCommand, previousDevice := commandOutput, ipmiDevice
	t.Cleanup(func() { commandOutput, ipmiDevice = previousCommand, previousDevice })
	ipmiDevice = filepath.Join(t.TempDir(), "ipmi0")
	commandOutput = func(name string, args ...string) string { return "No sensors found!\n" }

	if output := captureOutput(showChassisEnvironment); !strings.Contains(output, "No environment sensors found") {
		t.Fatalf("a VM has no sensors:\n%s", output)
	}

	os.WriteFile(ipmiDevice, nil, 0644)
	commandOutput = func(name string, args ...string) string {
		if name == ipmitoolBinary && args[2] == "Fan" {
			return dellIPMIFans
		}
		return ""
	}
	output := captureOutput(showChassisEnvironment)
	if !strings.Contains(output, "Fan    Fan1A  OK      6720 RPM") {
		t.Fatalf("fans from the BMC:\n%s", output)
	}
}
