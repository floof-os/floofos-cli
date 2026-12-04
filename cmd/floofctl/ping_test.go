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
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPingOptionsMapToIputils(t *testing.T) {
	cases := map[string]string{
		"ping 192.0.2.1": "-n -4 -O 192.0.2.1",
		"ping 192.0.2.1 count 3 size 1472 do-not-fragment":    "-n -4 -O -c 3 -s 1472 -M do 192.0.2.1",
		"ping 2001:db8::1 source 2001:db8::2 ttl 4 tos 184":   "-n -6 -O -t 4 -Q 184 -I 2001:db8::2 2001:db8::1",
		"ping 192.0.2.1 interface ge-1-0 interval 0.2 wait 2": "-n -4 -O -i 0.2 -W 2 -I ge-1-0 192.0.2.1",
		"ping 192.0.2.1 rapid":                                "-n -4 -c 5 -i 0.2 192.0.2.1",
		"ping 192.0.2.1 rapid count 100":                      "-n -4 -c 100 -i 0.2 192.0.2.1",
	}
	for line, want := range cases {
		request, problem := parsePing(strings.Fields(line))
		if problem == "" {
			problem = request.resolve()
		}
		if problem != "" || strings.Join(request.arguments(), " ") != want {
			t.Errorf("%s: %q %q, want %q", line, strings.Join(request.arguments(), " "), problem, want)
		}
	}

	for line, want := range map[string]string{
		"ping":                         "error: missing destination",
		"ping 192.0.2.1 count":         "error: missing value after count",
		"ping 192.0.2.1 count 0":       "error: invalid count '0'",
		"ping 192.0.2.1 ttl 300":       "error: invalid ttl '300'",
		"ping 192.0.2.1 interval 0":    "error: invalid interval '0'",
		"ping 192.0.2.1 source ge-1-0": "error: invalid source address 'ge-1-0'",
		"ping 192.0.2.1 source 192.0.2.2 interface ge-1-0": "error: use either source or interface",
		"ping 192.0.2.1 xyz":                               "unknown input `xyz?'",
		"ping 192.0.2.1 inet6":                             "error: 192.0.2.1 is not an IPv6 address",
	} {
		request, problem := parsePing(strings.Fields(line))
		if problem == "" {
			problem = request.resolve()
		}
		if !strings.HasPrefix(problem, want) {
			t.Errorf("%s: got %q, want %q", line, problem, want)
		}
	}
}

func TestPingResolvesHostNamesPerFamily(t *testing.T) {
	previous := lookupHost
	t.Cleanup(func() { lookupHost = previous })
	lookupHost = func(host string) ([]net.IP, error) {
		if host == "dns.google" {
			return []net.IP{net.ParseIP("2001:4860:4860::8888"), net.ParseIP("8.8.8.8")}, nil
		}
		return nil, errors.New("no such host")
	}

	for line, want := range map[string]string{"ping dns.google": "8.8.8.8", "ping ipv6 dns.google": "2001:4860:4860::8888", "ping dns.google inet6": "2001:4860:4860::8888"} {
		request, _ := parsePing(strings.Fields(line))
		if problem := request.resolve(); problem != "" || request.address != want {
			t.Errorf("%s resolved to %q (%s), want %s", line, request.address, problem, want)
		}
	}
	request, _ := parsePing(strings.Fields("ping unknown.example"))
	if problem := request.resolve(); !strings.HasPrefix(problem, "error: cannot resolve unknown.example") {
		t.Fatalf("problem %q", problem)
	}
}

func formatPing(t *testing.T, line string, output string) string {
	t.Helper()
	request, _ := parsePing(strings.Fields(line))
	request.resolve()
	formatter := &pingOutput{request: request, failed: map[string]bool{}}
	var result strings.Builder
	for _, text := range strings.Split(output, "\n") {
		result.WriteString(formatter.format(text))
	}
	return result.String()
}

func TestPingPrintsLikeJunos(t *testing.T) {
	iputils := `PING 172.16.32.1 (172.16.32.1) 56(84) bytes of data.
64 bytes from 172.16.32.1: icmp_seq=1 ttl=64 time=0.728 ms
no answer yet for icmp_seq=2
64 bytes from 172.16.32.1: icmp_seq=3 ttl=64 time=0.300 ms

--- 172.16.32.1 ping statistics ---
3 packets transmitted, 2 received, 33.3333% packet loss, time 2019ms
rtt min/avg/max/mdev = 0.300/0.514/0.728/0.214 ms`
	want := `PING 172.16.32.1 (172.16.32.1): 56 data bytes
64 bytes from 172.16.32.1: icmp_seq=1 ttl=64 time=0.728 ms
Request timeout for icmp_seq 2
64 bytes from 172.16.32.1: icmp_seq=3 ttl=64 time=0.300 ms

--- 172.16.32.1 ping statistics ---
3 packets transmitted, 2 packets received, 33% packet loss
round-trip min/avg/max/stddev = 0.300/0.514/0.728/0.214 ms
`
	if got := formatPing(t, "ping 172.16.32.1", iputils); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestPingShowsUnreachablesOnce(t *testing.T) {
	iputils := `PING 198.51.100.7 (198.51.100.7) 56(84) bytes of data.
From 198.15.25.9 icmp_seq=1 Destination Net Unreachable
no answer yet for icmp_seq=1
From 198.15.25.9 icmp_seq=2 Destination Net Unreachable
pipe 2

--- 198.51.100.7 ping statistics ---
2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 1013ms`
	want := `PING 198.51.100.7 (198.51.100.7): 56 data bytes
From 198.15.25.9: icmp_seq=1 Destination Net Unreachable
From 198.15.25.9: icmp_seq=2 Destination Net Unreachable

--- 198.51.100.7 ping statistics ---
2 packets transmitted, 0 packets received, 100% packet loss
`
	if got := formatPing(t, "ping 198.51.100.7", iputils); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRapidPingPrintsMarks(t *testing.T) {
	iputils := `PING 172.16.32.1 (172.16.32.1) 56(84) bytes of data.
64 bytes from 172.16.32.1: icmp_seq=1 ttl=64 time=0.7 ms
64 bytes from 172.16.32.1: icmp_seq=2 ttl=64 time=0.3 ms
64 bytes from 172.16.32.1: icmp_seq=4 ttl=64 time=0.4 ms

--- 172.16.32.1 ping statistics ---
5 packets transmitted, 3 received, 40% packet loss, time 801ms
rtt min/avg/max/mdev = 0.300/0.466/0.700/0.170 ms, pipe 2`
	want := `PING 172.16.32.1 (172.16.32.1): 56 data bytes
!!!..
--- 172.16.32.1 ping statistics ---
5 packets transmitted, 3 packets received, 40% packet loss
round-trip min/avg/max/stddev = 0.300/0.466/0.700/0.170 ms
`
	if got := formatPing(t, "ping 172.16.32.1 rapid", iputils); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestPingRunsIputilsAndReportsFailure(t *testing.T) {
	bin := t.TempDir()
	previous := pingBinary
	t.Cleanup(func() { pingBinary = previous })
	pingBinary = filepath.Join(bin, "ping")
	script := "#!/bin/sh\necho \"$@\" > \"" + filepath.Join(bin, "args") + "\"\n" +
		"echo 'PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.'\necho 'no answer yet for icmp_seq=1'\n" +
		"echo\necho '--- 192.0.2.1 ping statistics ---'\necho '5 packets transmitted, 0 received, 100% packet loss, time 4090ms'\n"
	os.WriteFile(pingBinary, []byte(script), 0755)

	lastCommandFailed = false
	output := captureOutput(func() { executePing(strings.Fields("ping 192.0.2.1")) })
	if !strings.Contains(output, "Request timeout for icmp_seq 1") || !strings.Contains(output, "5 packets transmitted, 0 packets received, 100% packet loss") {
		t.Fatalf("output:\n%s", output)
	}
	if !lastCommandFailed {
		t.Fatal("a ping without replies must fail for scripts")
	}
	if args, _ := os.ReadFile(filepath.Join(bin, "args")); !strings.Contains(string(args), "-c 5") {
		t.Fatalf("without a terminal the ping must stop by itself after 5 packets: %s", args)
	}
}

func TestPingHelpListsTheJunosOptions(t *testing.T) {
	newTestSession(t, nil)
	currentMode = OperationalMode
	if output := captureOutput(func() { showHelp("ping ?") }); !strings.Contains(output, "<host>") || strings.Contains(output, "repeat") {
		t.Fatalf("ping ? must show the FloofOS ping, not the VPP one:\n%s", output)
	}
	output := captureOutput(func() { showHelp("ping 192.0.2.1 ?") })
	for _, want := range []string{"<cr>", "count", "rapid", "source", "do-not-fragment"} {
		if !strings.Contains(output, want) {
			t.Errorf("ping <host> ? is missing %q:\n%s", want, output)
		}
	}
}

func TestPingTabCompletionOffersTheJunosOptions(t *testing.T) {
	newTestSession(t, nil)
	got := completionsFor(t, OperationalMode, "ping 192.0.2.1 co")
	if len(got) != 1 || strings.TrimSpace(got[0]) != "ping 192.0.2.1 count" {
		t.Fatalf("ping 192.0.2.1 co<Tab> must complete count: %v", got)
	}
	got = completionsFor(t, OperationalMode, "ping 192.0.2.1 count 3 ")
	assertContains(t, got, "ping 192.0.2.1 count 3 rapid")
	assertMissing(t, got, "ping 192.0.2.1 count 3 count")
	assertMissing(t, got, "ping 192.0.2.1 count 3 repeat")
	if got := completionsFor(t, OperationalMode, "ping 192.0.2.1 count "); len(got) != 0 {
		t.Fatalf("a number is expected after count: %v", got)
	}
}
