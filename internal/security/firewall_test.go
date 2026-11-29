/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package security

import (
	"strings"
	"testing"
)

func TestBannedAddressesAreReadFromTheJailStatus(t *testing.T) {
	output := "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t1\n|  |- Total failed:\t9\n|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t5\n   `- Banned IP list:\t198.51.100.9 203.0.113.50\n"
	if got := strings.Join(bannedAddresses(output), " "); got != "198.51.100.9 203.0.113.50" {
		t.Fatalf("banned addresses %q", got)
	}
	if got := bannedAddresses("Status for the jail: sshd\n`- Actions\n   `- Banned IP list:\t\n"); len(got) != 0 {
		t.Fatalf("empty list read as %q", got)
	}
}

func TestFail2banJailFollowsTheServices(t *testing.T) {
	scratch := t.TempDir()
	previous := fail2banFloofLocal
	t.Cleanup(func() { fail2banFloofLocal = previous })
	fail2banFloofLocal = scratch + "/floofos.local"

	settings := fail2banSettings{MaxRetry: 5, BanTime: 3600, FindTime: 300, Port: 2298}
	if strings.Contains(fail2banJail(settings), "floofos-telnet") {
		t.Fatal("the telnet jail must only exist while telnet is enabled")
	}

	settings.TelnetPort = 2323
	if _, err := writeChanged(fail2banFloofLocal, fail2banJail(settings)); err != nil {
		t.Fatal(err)
	}
	if got := readFail2banSettings(); got != settings {
		t.Fatalf("settings read back as %+v, want %+v", got, settings)
	}
	if !strings.Contains(fail2banJail(settings), "[floofos-telnet]\nenabled = true\nport = 2323\nfilter = pam-generic[_daemon=login]") {
		t.Fatalf("telnet jail:\n%s", fail2banJail(settings))
	}
	if !strings.Contains(fail2banAction(), "actionban = ip netns exec dataplane nft add element inet floofos <blset>") {
		t.Fatalf("ban action:\n%s", fail2banAction())
	}
}
