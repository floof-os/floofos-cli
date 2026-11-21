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
