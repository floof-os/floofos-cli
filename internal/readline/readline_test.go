/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package readline

import "testing"

func TestCompletionExtendsLine(t *testing.T) {
	cases := []struct {
		completion string
		line       string
		want       bool
	}{
		{"configure", "conf", true},
		{"show bgp", "show bg", true},
		{"show bgp", "sh bg", true},
		{"show bgp ", "sh ", true},
		{"set bgp peer", "se bgp pe", true},
		{"show bgp", "show", true},
		{"show running-config", "SH RUNN", true},
		{"show bgp", "set bg", false},
		{"bgp", "show bg", false},
		{"show", "show bgp", false},
	}

	for _, test := range cases {
		if got := completionExtendsLine(test.completion, test.line); got != test.want {
			t.Errorf("completionExtendsLine(%q, %q) = %v, want %v", test.completion, test.line, got, test.want)
		}
	}
}

func TestEditingKeysWorkLikeJunos(t *testing.T) {
	line := []byte("show bgp peer UP1")
	cases := []struct {
		name    string
		key     byte
		pos     int
		line    string
		wantPos int
	}{
		{"ctrl-u kills to the start", 21, 9, "peer UP1", 0},
		{"ctrl-k kills to the end", 11, 9, "show bgp ", 9},
		{"ctrl-w deletes the word before the cursor", 23, len(line), "show bgp peer ", 14},
		{"ctrl-w skips the spaces first", 23, 9, "show peer UP1", 5},
		{"ctrl-a goes home", 1, 9, string(line), 0},
		{"ctrl-e goes to the end", 5, 3, string(line), len(line)},
		{"ctrl-b moves back", 2, 3, string(line), 2},
		{"ctrl-f moves forward", 6, 3, string(line), 4},
	}
	for _, c := range cases {
		got, pos := editLine(line, c.pos, c.key)
		if string(got) != c.line || pos != c.wantPos {
			t.Errorf("%s: got %q at %d, want %q at %d", c.name, got, pos, c.line, c.wantPos)
		}
	}
	if string(line) != "show bgp peer UP1" {
		t.Fatalf("editing must not change the caller's line: %q", line)
	}
}
