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
	_ "embed"
	"regexp"
	"sort"
	"strings"
)

//go:embed vpp-cli-26.10.txt
var vppReference string

type vppCommand struct {
	keywords   []string
	interfaces bool
}

var (
	interfacePlaceholder = regexp.MustCompile(`(?i)<(interface|intfc|intf|if-?name|interface-name|if_name|ifname|sw[-_]if[-_]name)>|\{interface\}`)
	choicePattern        = regexp.MustCompile(`<([^<>]*)>`)
	usageWordPattern     = regexp.MustCompile(`^[a-z][a-z0-9_.+-]*$`)

	vppCommands, vppTree = loadVPPReference(vppReference)
)

func usageKeywords(path, usage string) ([]string, bool) {
	if !strings.HasPrefix(strings.ToLower(usage), strings.ToLower(path)) {
		return nil, false
	}
	rest := usage[len(path):]
	interfaces := interfacePlaceholder.MatchString(rest)
	rest = interfacePlaceholder.ReplaceAllString(rest, " ")

	var keywords []string
	seen := map[string]bool{}
	add := func(word string) {
		if usageWordPattern.MatchString(word) && !seen[word] {
			seen[word] = true
			keywords = append(keywords, word)
		}
	}

	for _, group := range choicePattern.FindAllStringSubmatch(rest, -1) {
		if strings.Contains(group[1], "|") {
			for _, choice := range strings.Split(group[1], "|") {
				add(strings.TrimSpace(choice))
			}
		}
	}
	rest = choicePattern.ReplaceAllString(rest, " ")
	for _, word := range strings.FieldsFunc(rest, func(char rune) bool { return strings.ContainsRune(" \t[]{}|()", char) }) {
		add(word)
	}
	return keywords, interfaces
}

func loadVPPReference(text string) (map[string]*vppCommand, map[string][]string) {
	commands := map[string]*vppCommand{}
	children := map[string]map[string]bool{}

	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		path, usage, _ := strings.Cut(line, "\t")
		keywords, interfaces := usageKeywords(path, usage)
		commands[path] = &vppCommand{keywords: keywords, interfaces: interfaces}

		words := strings.Fields(path)
		for index := range words {
			parent := strings.Join(words[:index], " ")
			if children[parent] == nil {
				children[parent] = map[string]bool{}
			}
			children[parent][words[index]] = true
		}
	}

	tree := map[string][]string{}
	for parent, words := range children {
		for word := range words {
			tree[parent] = append(tree[parent], word)
		}
		sort.Strings(tree[parent])
	}
	return commands, tree
}

func vppInterfaceNames() []string {
	var names []string
	for name := range parseInterfaceCounters(vppctl("show", "interface")) {
		if name != "local0" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func vppRootWords() []string {
	if currentMode != ConfigurationMode {
		return nil
	}
	return vppTree[""]
}

func vppCompletions(typed []string) ([]string, bool) {
	candidates := append([]string{}, vppTree[strings.Join(typed, " ")]...)
	matched := len(candidates) > 0

	for cut := len(typed); cut >= 1; cut-- {
		command, found := vppCommands[strings.Join(typed[:cut], " ")]
		if !found {
			continue
		}
		used := map[string]bool{}
		for _, word := range typed[cut:] {
			used[word] = true
		}
		for _, keyword := range command.keywords {
			if !used[keyword] {
				candidates = append(candidates, keyword)
			}
		}
		if command.interfaces {
			candidates = append(candidates, vppInterfaceNames()...)
		}
		return candidates, true
	}
	return candidates, matched
}

func mergeWords(first, second []string) []string {
	seen := map[string]bool{}
	var merged []string
	for _, word := range append(append([]string{}, first...), second...) {
		if !seen[word] {
			seen[word] = true
			merged = append(merged, word)
		}
	}
	return merged
}
