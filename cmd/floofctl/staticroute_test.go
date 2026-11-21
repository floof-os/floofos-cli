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
	"reflect"
	"strings"
	"testing"
)

func newStaticRouteTest(t *testing.T, birdScript string) string {
	t.Helper()

	newTestSession(t, nil)

	scratch := t.TempDir()
	previousFile := staticRoutesFile
	previousInterfaces := linuxInterfaceDir
	previousChanged := staticRoutesChanged
	t.Cleanup(func() {
		staticRoutesFile = previousFile
		linuxInterfaceDir = previousInterfaces
		staticRoutesChanged = previousChanged
	})

	staticRoutesFile = filepath.Join(scratch, "manual-static.conf")
	linuxInterfaceDir = filepath.Join(scratch, "net")
	staticRoutesChanged = false

	if err := os.MkdirAll(filepath.Join(linuxInterfaceDir, "ge-1-0"), 0755); err != nil {
		t.Fatal(err)
	}

	bin := filepath.Join(scratch, "bin")
	if err := os.MkdirAll(bin, 0755); err != nil {
		t.Fatal(err)
	}
	birdcLog := filepath.Join(scratch, "birdc.log")
	scripts := map[string]string{
		"bird":  "#!/bin/sh\n" + birdScript,
		"birdc": "#!/bin/sh\necho \"$@\" >> " + birdcLog + "\necho Reconfigured\n",
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	return birdcLog
}

func TestStaticRouteForms(t *testing.T) {
	translated := map[string]string{
		"ip route add 0.0.0.0/0 via 172.16.32.1":                  "route 0.0.0.0/0 via 172.16.32.1;",
		"ip route add 10.0.0.5/8 via 172.16.32.1":                 "route 10.0.0.0/8 via 172.16.32.1;",
		"ip route add 10.0.0.0/8 via 172.16.32.1 ge-1-0":          `route 10.0.0.0/8 via 172.16.32.1 dev "ge-1-0";`,
		"ip route add 10.0.0.0/8 via 172.16.32.1 weight 5":        "route 10.0.0.0/8 via 172.16.32.1 weight 5;",
		"ip route add 10.0.0.0/8 via ge-1-0":                      `route 10.0.0.0/8 via "ge-1-0";`,
		"ip route add 10.0.0.0/8 via drop":                        "route 10.0.0.0/8 blackhole;",
		"ip route add ::/0 via fe80::1 ge-1-0":                    `route ::/0 via fe80::1 dev "ge-1-0";`,
		"ip route add 2001:db8::/32 via 2001:db8::1":              "route 2001:db8::/32 via 2001:db8::1;",
		"ip route add 10.0.0.0/8 via 172.16.32.1 ge-1-0 weight 2": `route 10.0.0.0/8 via 172.16.32.1 dev "ge-1-0" weight 2;`,
	}

	for statement, want := range translated {
		rendered := renderStaticRoutes([]string{statement})
		if !strings.Contains(rendered, want) {
			t.Errorf("%q rendered as:\n%s\nwant %q", statement, rendered, want)
		}
	}

	for _, statement := range []string{
		"ip route add 0.0.0.0 via 172.16.32.1",
		"ip route add 10.0.0.0/8 table 100 via 172.16.32.1",
		"ip route add 10.0.0.0/8 via 172.16.32.1 preference 5",
		"ip route add 10.0.0.0/8 via 172.16.32.1 next-hop-table 2",
		"ip route add 10.0.0.0/8 via 172.16.32.1 ge-1-0 out-labels 100",
		"ip route add 10.0.0.0/8 via 172.16.32.1 via 172.16.32.2",
		"ip route add 10.0.0.0/8 via 2001:db8::1",
		"ip route add 2001:db8::/32 via 172.16.32.1",
		"ip route add 10.0.0.0/8 via 172.16.32.1 weight 0",
		"ip route add count 10 10.0.0.0/8 via 172.16.32.1",
		"ip route add 10.0.0.0/8",
		"ip route del 10.0.0.0/8 via 172.16.32.1",
	} {
		if _, ok := parseStaticRoute(statement); ok {
			t.Errorf("%q should stay a VPP-only route", statement)
		}
	}
}

func TestStaticRoutesRenderIntoOneBIRDFile(t *testing.T) {
	rendered := renderStaticRoutes([]string{
		"ip route add 10.0.0.0/8 via 172.16.32.2 weight 3",
		"ip route add 2001:db8::/32 via 2001:db8::1",
		"ip route add 10.0.0.0/8 via 172.16.32.1 weight 2",
		"ip route add 0.0.0.0/0 via 172.16.32.1",
	})

	for _, wanted := range []string{
		"# ip route add 0.0.0.0/0 via 172.16.32.1\n",
		"protocol static floofos_static4 {\n  ipv4 { preference 210; };\n",
		"route 10.0.0.0/8 via 172.16.32.1 weight 2 via 172.16.32.2 weight 3;",
		"protocol static floofos_static6 {\n  ipv6 { preference 210; };\n",
	} {
		if !strings.Contains(rendered, wanted) {
			t.Errorf("rendered file is missing %q:\n%s", wanted, rendered)
		}
	}

	if strings.Contains(renderStaticRoutes([]string{"ip route add 0.0.0.0/0 via 172.16.32.1"}), "floofos_static6") {
		t.Error("an empty IPv6 protocol was rendered")
	}
}

func TestStaticRouteFileRoundTrip(t *testing.T) {
	newStaticRouteTest(t, "exit 0\n")

	statements := []string{
		"ip route add 0.0.0.0/0 via 172.16.32.1",
		"ip route add 10.0.0.0/8 via 172.16.32.1 ge-1-0",
	}
	if err := writeStaticRoutes(statements); err != nil {
		t.Fatal(err)
	}
	if got := readStaticRoutes(); !reflect.DeepEqual(got, statements) {
		t.Fatalf("readStaticRoutes() = %v", got)
	}

	if err := writeStaticRoutes(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staticRoutesFile); !os.IsNotExist(err) {
		t.Fatalf("an empty route list must remove the file: %v", err)
	}
}

func TestStaticRouteIsStagedLikeEveryOtherStatement(t *testing.T) {
	newStaticRouteTest(t, "exit 0\n")

	statement := "ip route add 0.0.0.0/0 via 172.16.32.1"
	if !stageConfigStatement(statement) {
		t.Fatal("the route was not staged")
	}
	if got := getPrompt(); !strings.Contains(got, "[1]") {
		t.Fatalf("prompt after staging = %q", got)
	}
	if !strings.Contains(configSession.Compare(), "+  "+statement) {
		t.Fatalf("show compare = %q", configSession.Compare())
	}
	if _, err := os.Stat(staticRoutesFile); !os.IsNotExist(err) {
		t.Fatal("staging must not touch the BIRD file")
	}

	if !stageConfigStatement("ip route del 0.0.0.0/0 via 172.16.32.1") {
		t.Fatal("removing a staged route was not staged")
	}
	if count := configSession.Count(); count != 0 {
		t.Fatalf("staged route survived its removal, count = %d", count)
	}
}

func TestVPPOnlyRoutesAreNotStaged(t *testing.T) {
	newStaticRouteTest(t, "exit 0\n")

	for _, statement := range []string{
		"ip route add 10.0.0.0/8 table 100 via 172.16.32.1",
		"ip route add 10.0.0.0/8 via 172.16.32.1 preference 5",
		"ip route add 10.0.0.0/8 via 172.16.32.1 no-such-interface",
		"ip route add 10.0.0.0/8 via no-such-interface",
		"ip route add 0.0.0.0 via 172.16.32.1",
		"ip route del 10.0.0.0/8 via 172.16.32.1",
	} {
		if stageConfigStatement(statement) {
			t.Errorf("%q was staged", statement)
		}
	}
	if count := configSession.Count(); count != 0 {
		t.Errorf("count = %d", count)
	}
}

func TestCommitWritesStaticRoutesAndReloadsBIRD(t *testing.T) {
	birdcLog := newStaticRouteTest(t, "exit 0\n")

	stageConfigStatement("ip route add 0.0.0.0/0 via 172.16.32.1")
	stageConfigStatement("ip route add 10.0.0.0/8 via 172.16.32.1")

	var applied bool
	output := captureOutput(func() { applied = applyCandidate() })
	if !applied {
		t.Fatalf("commit failed:\n%s", output)
	}

	want := []string{"ip route add 0.0.0.0/0 via 172.16.32.1", "ip route add 10.0.0.0/8 via 172.16.32.1"}
	if got := readStaticRoutes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("file holds %v", got)
	}

	reloadStaticRoutes()
	logged, err := os.ReadFile(birdcLog)
	if err != nil || strings.TrimSpace(string(logged)) != "configure" {
		t.Fatalf("birdc calls = %q, %v", logged, err)
	}

	reloadStaticRoutes()
	if logged, _ := os.ReadFile(birdcLog); strings.Count(string(logged), "configure") != 1 {
		t.Fatalf("BIRD was reloaded again without a change: %q", logged)
	}

	configSession.Committed(readStaticRoutes())
	if count := configSession.Count(); count != 0 {
		t.Fatalf("count after commit = %d", count)
	}

	if !stageConfigStatement("ip route del 10.0.0.0/8 via 172.16.32.1") {
		t.Fatal("removing a committed route was not staged")
	}
	if !strings.Contains(configSession.Compare(), "-  ip route add 10.0.0.0/8 via 172.16.32.1") {
		t.Fatalf("show compare = %q", configSession.Compare())
	}

	output = captureOutput(func() { applied = applyCandidate() })
	if !applied {
		t.Fatalf("second commit failed:\n%s", output)
	}
	if got := readStaticRoutes(); !reflect.DeepEqual(got, want[:1]) {
		t.Fatalf("file holds %v after the removal", got)
	}
}

func TestCommitRefusesRoutesBIRDCannotParse(t *testing.T) {
	newStaticRouteTest(t, "echo 'bird: /tmp/x:5:3 Link-local next hop needs an interface' >&2\nexit 1\n")

	stageConfigStatement("ip route add ::/0 via fe80::1")

	var applied bool
	output := captureOutput(func() { applied = applyCandidate() })
	if applied {
		t.Fatal("commit succeeded with a route BIRD rejects")
	}
	if !strings.Contains(output, "Link-local next hop needs an interface") {
		t.Fatalf("the BIRD error was not shown:\n%s", output)
	}
	if _, err := os.Stat(staticRoutesFile); !os.IsNotExist(err) {
		t.Fatal("a rejected route reached the BIRD file")
	}
	if configSession.Count() != 1 {
		t.Fatalf("the candidate was lost, count = %d", configSession.Count())
	}
}

func TestDeleteFormOfStaticRoute(t *testing.T) {
	form, supported := deleteFormFor("ip route add 10.0.0.0/8 via 172.16.32.1 ge-1-0")
	if !supported || form != "ip route del 10.0.0.0/8 via 172.16.32.1 ge-1-0" {
		t.Fatalf("deleteFormFor = %q %v", form, supported)
	}
}

func TestRollbackRemovesRoutesAddedAfterTheBackup(t *testing.T) {
	newStaticRouteTest(t, "exit 0\n")

	if err := writeStaticRoutes([]string{"ip route add 0.0.0.0/0 via 172.16.32.1"}); err != nil {
		t.Fatal(err)
	}

	previous := configFiles
	t.Cleanup(func() { configFiles = previous })
	configFiles = []string{staticRoutesFile}

	if !restoreConfigFiles(t.TempDir()) {
		t.Fatal("restore failed")
	}
	if routes := readStaticRoutes(); len(routes) != 0 {
		t.Fatalf("routes survived the rollback: %v", routes)
	}
}

func TestRunningConfigShowsStaticRoutes(t *testing.T) {
	newStaticRouteTest(t, "exit 0\n")

	statement := "ip route add 0.0.0.0/0 via 172.16.32.1"
	if err := writeStaticRoutes([]string{statement}); err != nil {
		t.Fatal(err)
	}

	if rendered := buildConfiguration(); strings.Count(rendered, statement) != 1 {
		t.Fatalf("show running-config should list the route once:\n%s", rendered)
	}
	if running := renderRunningConfig(); strings.Join(running, "\n") == "" || !strings.Contains(strings.Join(running, "\n"), statement) {
		t.Fatalf("the candidate baseline is missing the route: %v", running)
	}
}

func TestCommitWarnsWhenAbsentInterfaceConfigWillBeDropped(t *testing.T) {
	previous := vppcfgConfigFile
	t.Cleanup(func() { vppcfgConfigFile = previous })
	vppcfgConfigFile = filepath.Join(t.TempDir(), "vppcfg.vpp")

	if output := captureOutput(warnAbsentInterfaceConfig); output != "" {
		t.Fatalf("a missing file should stay silent, got %q", output)
	}

	content := "comment { vppcfg create: 2 CLI statement(s) follow }\n" +
		"comment { floofos-absent: lcp create xe-3-0 host-if xe-3-0 }\n" +
		"lcp create ge-1-0 host-if ge-1-0\n" +
		"comment { floofos-absent: set interface ip address xe-3-0 10.0.3.1/24 }\n"
	if err := os.WriteFile(vppcfgConfigFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	output := captureOutput(warnAbsentInterfaceConfig)
	for _, wanted := range []string{
		"Warning: this commit drops 2 saved lines",
		"  lcp create xe-3-0 host-if xe-3-0\n",
		"  set interface ip address xe-3-0 10.0.3.1/24\n",
		"rollback",
	} {
		if !strings.Contains(output, wanted) {
			t.Errorf("warning is missing %q:\n%s", wanted, output)
		}
	}
	if strings.Contains(output, "ge-1-0") || strings.Contains(output, "vppcfg create") {
		t.Errorf("warning mentions a line that is not dropped:\n%s", output)
	}

	if err := os.WriteFile(vppcfgConfigFile, []byte("lcp create ge-1-0 host-if ge-1-0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if output := captureOutput(warnAbsentInterfaceConfig); output != "" {
		t.Fatalf("nothing is dropped, got %q", output)
	}
}
