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
	"strings"
	"testing"
)

func completionsFor(t *testing.T, mode Mode, line string) []string {
	t.Helper()

	previous := currentMode
	currentMode = mode
	defer func() { currentMode = previous }()

	return completer(line)
}

func assertContains(t *testing.T, got []string, want string) {
	t.Helper()

	for _, candidate := range got {
		if strings.TrimSpace(candidate) == want {
			return
		}
	}
	t.Fatalf("expected %q in completions, got %v", want, got)
}

func assertMissing(t *testing.T, got []string, unwanted string) {
	t.Helper()

	for _, candidate := range got {
		if strings.TrimSpace(candidate) == unwanted {
			t.Fatalf("did not expect %q in completions, got %v", unwanted, got)
		}
	}
}

func TestCompleterDescendsAfterTrailingSpace(t *testing.T) {
	got := completionsFor(t, ConfigurationMode, "set system logging ")
	assertContains(t, got, "set system logging enable")
	assertContains(t, got, "set system logging disable")
}

func TestCompleterOffersBGPAtTopLevel(t *testing.T) {
	assertContains(t, completionsFor(t, ConfigurationMode, "set b"), "set bgp")
	assertContains(t, completionsFor(t, OperationalMode, "show b"), "show bgp")
}

func TestCompleterDropsShowLog(t *testing.T) {
	got := completionsFor(t, OperationalMode, "show lo")
	assertMissing(t, got, "show log")
	assertContains(t, got, "show logging")
}

func TestCompleterOffersSSHKeyAfterPassword(t *testing.T) {
	got := completionsFor(t, ConfigurationMode, "create user irsyad password secret123 ")
	assertContains(t, got, "create user irsyad password secret123 ssh-key")
}

func TestCompleterDescendsIntoBGPPeerGroups(t *testing.T) {
	previous := bgpConfig
	bgpConfig = &BGPConfig{
		Templates: map[string]*BGPPeer{},
		Peers:     map[string]*BGPPeer{"upstream": {}},
	}
	defer func() { bgpConfig = previous }()

	assertContains(t, completionsFor(t, ConfigurationMode, "set bgp peer "), "set bgp peer upstream")
	assertContains(t, completionsFor(t, ConfigurationMode, "set bgp peer upstream "), "set bgp peer upstream remote-as")
	assertContains(t, completionsFor(t, ConfigurationMode, "set bgp peer upstream session "), "set bgp peer upstream session passive")
	assertContains(t, completionsFor(t, ConfigurationMode, "set bgp peer upstream session passive "), "set bgp peer upstream session passive disable")
	assertContains(t, completionsFor(t, ConfigurationMode, "set bgp peer upstream shutdown "), "set bgp peer upstream shutdown disable")
}

func TestCompleterKeepsPartialWordMatching(t *testing.T) {
	assertContains(t, completionsFor(t, ConfigurationMode, "set system log"), "set system logging")
	assertContains(t, completionsFor(t, ConfigurationMode, "set system logging en"), "set system logging enable")
}

func TestParsePathvectorStatus(t *testing.T) {
	raw := strings.Join([]string{
		"PEER       AS      NEIGHBOR        STATE  IN     OUT   SINCE                INFO",
		"kernel1    -       -               up     0      1067  2026-06-14 09:37:08",
		"rpki1      -       -               up     760051 0     2026-07-28 13:44:26  Established",
		"NAP_PGAS   58463   103.23.183.184  up     1534   1     2026-07-29 14:57:54  Established",
		"COMIX      58495   157.15.182.244  down   0      0     2026-08-15 02:01:56  Idle",
		"GPMIX      59282   103.161.135.41  down   0      0     2026-08-15 02:01:56  Socket: Connection refused",
	}, "\n")

	sessions, rpki := parsePathvectorStatus(raw)
	if len(sessions) != 3 {
		t.Fatalf("expected 3 BGP sessions, got %d", len(sessions))
	}
	if sessions[2].state != "Socket: Connection refused" {
		t.Fatalf("expected the full BIRD info string, got %q", sessions[2].state)
	}
	if sessions[0].peer != "NAP_PGAS" || sessions[0].as != "58463" || sessions[0].received != 1534 {
		t.Fatalf("unexpected first session: %+v", sessions[0])
	}
	if sessions[1].state != "Idle" {
		t.Fatalf("expected Idle state, got %q", sessions[1].state)
	}
	if rpki != "up (760051 ROAs)" {
		t.Fatalf("unexpected rpki summary: %q", rpki)
	}
}

func TestParseAuditLine(t *testing.T) {
	entry, ok := parseAuditLine("2026-08-20 13:40:02 [CMD] irsyad: show users")
	if !ok {
		t.Fatal("expected the audit line to parse")
	}
	if entry.user != "irsyad" || entry.level != "CMD" || entry.message != "show users" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if entry.timestamp != "2026-08-20 13:40:02" {
		t.Fatalf("unexpected timestamp: %q", entry.timestamp)
	}
	if _, ok := parseAuditLine("garbage"); ok {
		t.Fatal("expected malformed lines to be rejected")
	}
}

func TestIsPasswordHash(t *testing.T) {
	if !isPasswordHash("$6$rounds=5000$abc$def") {
		t.Fatal("expected a sha512-crypt hash to be recognised")
	}
	if isPasswordHash("Irsyad_123") {
		t.Fatal("expected a plaintext password to be rejected")
	}
}

func TestCompleterDeleteBGPValueLists(t *testing.T) {
	previous := bgpConfig
	bgpConfig = &BGPConfig{
		Global: BGPGlobal{
			Prefixes: []string{"192.0.2.0/24"},
			Kernel:   &BGPKernel{Accept4: []string{"198.51.100.0/24"}},
			MRT:      map[string]*BGPMRT{"collector": {}},
		},
		Templates: map[string]*BGPPeer{},
		Peers: map[string]*BGPPeer{
			"upstream": {
				Neighbors:   []string{"192.0.2.1", "2001:db8::1"},
				AddOnImport: []string{"65001,100"},
			},
		},
	}
	defer func() { bgpConfig = previous }()

	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp peer "), "delete bgp peer upstream")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp peer upstream "), "delete bgp peer upstream neighbor")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp peer upstream neighbor "), "delete bgp peer upstream neighbor 192.0.2.1")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp peer upstream session "), "delete bgp peer upstream session passive")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp peer upstream community add-on-import "), "delete bgp peer upstream community add-on-import 65001,100")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp prefixes "), "delete bgp prefixes 192.0.2.0/24")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp system mrt "), "delete bgp system mrt collector")
	assertContains(t, completionsFor(t, ConfigurationMode, "delete bgp system kernel accept4 "), "delete bgp system kernel accept4 198.51.100.0/24")
}

func TestPathvectorFatalIsNotParsedAsASession(t *testing.T) {
	raw := `time="2026-10-25T04:43:39+07:00" level=fatal msg="validation: for 'ASN' failed on the 'required' tag\nKey: 'Config.RouterID' Error:Field validation for 'RouterID' failed on the 'required' tag"
`

	message, failed := pathvectorFailure(raw)
	if !failed {
		t.Fatal("a pathvector fatal line must be reported as a failure")
	}
	if !strings.Contains(message, "ASN") {
		t.Fatalf("the failure message was lost: %q", message)
	}
	if strings.Contains(message, "\\n") {
		t.Fatalf("the message must be flattened to one line: %q", message)
	}

	sessions, rpki := parsePathvectorStatus(raw)
	if len(sessions) != 0 {
		t.Fatalf("the error line was parsed as %d sessions: %+v", len(sessions), sessions)
	}
	if rpki != "" {
		t.Fatalf("unexpected rpki value: %q", rpki)
	}
}

func TestPathvectorSuccessIsNotMistakenForFailure(t *testing.T) {
	raw := `PEER        AS      NEIGHBOR      STATE        IN   OUT  SINCE                INFO
rpki        -       -             up   760051  -    2026-10-25 03:00:00  -
transit-a   65000   192.0.2.1     up   120000  12   2026-10-25 03:10:00  Established
`

	if _, failed := pathvectorFailure(raw); failed {
		t.Fatal("healthy pathvector output must not be reported as a failure")
	}

	sessions, rpki := parsePathvectorStatus(raw)
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d: %+v", len(sessions), sessions)
	}
	if sessions[0].peer != "transit-a" || sessions[0].as != "65000" {
		t.Fatalf("unexpected session: %+v", sessions[0])
	}
	if !strings.Contains(rpki, "760051") {
		t.Fatalf("rpki info was lost: %q", rpki)
	}
}
