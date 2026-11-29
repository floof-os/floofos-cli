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

func useFakeWG(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = genkey ]; then echo 'PRIVATEKEY='; else cat >/dev/null; echo 'PUBLICKEY='; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "wg"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	previous := wireguardKeyDir
	t.Cleanup(func() { wireguardKeyDir = previous })
	wireguardKeyDir = filepath.Join(t.TempDir(), "wireguard")
}

func TestWireguardKeypairsAreMadeWhenTyped(t *testing.T) {
	newTestSession(t, nil)
	useFakeWG(t)

	output := captureOutput(func() { processCommandInstantHelp("create wireguard keypair name site-a") })
	if !strings.Contains(output, "WireGuard keypair 'site-a' generated") || !strings.Contains(output, "Private key: PRIVATEKEY=") {
		t.Fatalf("the keypair must be made at once, not at commit:\n%s", output)
	}
	if configSession.Count() != 0 {
		t.Fatalf("making a keypair is not a configuration change: %v", configSession.Candidate())
	}
	if info, err := os.Stat(filepath.Join(wireguardKeyDir, "site-a.private")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private key file: %v %v", info, err)
	}

	if output := captureOutput(func() { processCommandInstantHelp("create wireguard keypair") }); !strings.Contains(output, "'wg-key-1' generated") {
		t.Fatalf("a keypair without a name gets the next free wg-key-N:\n%s", output)
	}
	if got := wireguardKeypairNames(); strings.Join(got, " ") != "site-a wg-key-1" {
		t.Fatalf("keypairs are listed in order: %v", got)
	}

	processCommandInstantHelp("delete wireguard keypair site-a")
	if _, err := os.Stat(filepath.Join(wireguardKeyDir, "site-a.private")); !os.IsNotExist(err) {
		t.Fatal("delete wireguard keypair must remove the key at once")
	}
}

func TestWireguardKeypairNamesStayInsideTheKeyDirectory(t *testing.T) {
	newTestSession(t, nil)
	useFakeWG(t)

	for _, line := range []string{"create wireguard keypair name ../escape", "create wireguard keypair name .hidden", "create wireguard keypair name"} {
		if output := captureOutput(func() { processCommandInstantHelp(line) }); !strings.Contains(output, "error:") {
			t.Errorf("%q must be refused:\n%s", line, output)
		}
	}
	if output := captureOutput(func() { processCommandInstantHelp("create wireguard keypair site-b") }); !strings.Contains(output, "unknown input `site-b?'") {
		t.Errorf("a name without the name keyword must be refused:\n%s", output)
	}
	if entries, _ := os.ReadDir(filepath.Dir(wireguardKeyDir)); len(entries) > 1 {
		t.Fatalf("files were written next to the key directory: %v", entries)
	}
}

func TestOnlySuperUsersSeeWireguardPrivateKeys(t *testing.T) {
	newTestSession(t, nil)
	useFakeWG(t)
	captureOutput(func() { createWireguardKeypair("site-a") })

	if output := captureOutput(func() { showWireguardKeypair("site-a") }); !strings.Contains(output, "Private key: PRIVATEKEY=") {
		t.Fatalf("a super-user sees the private key:\n%s", output)
	}
	currentUser = &User{Username: "bob", Privilege: PrivilegeViewer}
	output := captureOutput(showWireguardKeypairs)
	if strings.Contains(output, "PRIVATEKEY=") || !strings.Contains(output, "Public key:  PUBLICKEY=") {
		t.Fatalf("a read-only user must see the public key only:\n%s", output)
	}
}

func TestVPPSecretsAreRedacted(t *testing.T) {
	cases := map[string]string{
		"wireguard create listen-port 51820 private-key KEY= src 192.0.2.1":                  `wireguard create listen-port 51820 private-key "****" src 192.0.2.1`,
		"wireguard peer add wg0 preshared-key PSK= public-key PUB= endpoint 192.0.2.2":       `wireguard peer add wg0 preshared-key "****" public-key PUB= endpoint 192.0.2.2`,
		"ipsec sa add 10 spi 1000 esp crypto-alg aes-gcm-128 crypto-key 0011 integ-key 2233": `ipsec sa add 10 spi 1000 esp crypto-alg aes-gcm-128 crypto-key "****" integ-key "****"`,
		"ikev2 profile set pr1 auth shared-key-mic string Vpp123":                            `ikev2 profile set pr1 auth shared-key-mic string "****"`,
		"bfd key set conf-key-id 1 type keyed-sha1 secret 0a0b0c":                            `bfd key set conf-key-id 1 type keyed-sha1 secret "****"`,
	}
	for statement, want := range cases {
		if got := redactSecrets(statement); got != want {
			t.Errorf("redactSecrets(%q)\n got %q\nwant %q", statement, got, want)
		}
	}

	newTestSession(t, nil)
	currentUser = &User{Username: "bob", Privilege: PrivilegeViewer}
	if got := viewableConfiguration("wireguard create listen-port 51820 private-key KEY= src 192.0.2.1\n!\n"); strings.Contains(got, "KEY=") {
		t.Fatalf("running config shows a VPP private key to a read-only user:\n%s", got)
	}
}
