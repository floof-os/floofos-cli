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
	"errors"
	"strings"
	"testing"
)

var errDisabled = errors.New("disabled")

func TestTelnetSocketDropIn(t *testing.T) {
	scratch := t.TempDir()
	previous, previousSystemctl, previousJail, previousAction := telnetDropIn, systemctl, fail2banFloofLocal, fail2banFloofBan
	t.Cleanup(func() {
		telnetDropIn, systemctl, fail2banFloofLocal, fail2banFloofBan = previous, previousSystemctl, previousJail, previousAction
	})
	telnetDropIn = scratch + "/floofos.conf"
	fail2banFloofLocal = scratch + "/floofos.local"
	fail2banFloofBan = scratch + "/floofos-nftables.conf"

	var calls []string
	systemctl = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if strings.Contains(strings.Join(args, " "), "fail2ban") {
			return errDisabled
		}
		return nil
	}

	if got := telnetDropInContent(TelnetSettings{Port: 23}); got != "[Socket]\nListenStream=\nListenStream=23\n" {
		t.Fatalf("default drop-in:\n%s", got)
	}

	settings := TelnetSettings{Enabled: true, Port: 2323, Addresses: []string{"192.0.2.1", "2001:db8::1"}}
	if err := applyTelnet(settings); err != nil {
		t.Fatal(err)
	}
	if got := ReadTelnet(); got.Port != 2323 || strings.Join(got.Addresses, " ") != "192.0.2.1 2001:db8::1" || !got.Enabled {
		t.Fatalf("read back %+v", got)
	}
	if want := "daemon-reload,enable --now floofos-telnet.socket,restart floofos-telnet.socket"; !strings.HasPrefix(strings.Join(calls, ","), want) {
		t.Fatalf("systemctl calls %v", calls)
	}
	if !strings.Contains(fail2banJail(readFail2banSettings()), "port = 2323") {
		t.Fatal("the telnet jail must follow the telnet port")
	}

	calls = nil
	if err := applyTelnet(settings); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(calls, ","), "restart") {
		t.Fatalf("an unchanged socket was restarted: %v", calls)
	}

	systemctl = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "is-enabled" || strings.Contains(strings.Join(args, " "), "fail2ban") {
			return errDisabled
		}
		return nil
	}
	if err := DisableTelnet(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fail2banJail(readFail2banSettings()), "floofos-telnet") {
		t.Fatal("disabling telnet must drop its jail")
	}
}
