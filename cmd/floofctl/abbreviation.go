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
	"fmt"
	"sort"
	"strings"

	"github.com/floof-os/floofos-cli/internal/config"
)

func commandChoices(prefix []string) ([]string, bool) {
	key := strings.Join(prefix, " ")
	if len(prefix) == 0 {
		key = "_root_config"
		if currentMode == OperationalMode {
			key = "_root_op"
		}
	}

	seen := map[string]bool{}
	var keywords []string
	acceptsValue := false

	add := func(keyword string) {
		if !seen[keyword] {
			seen[keyword] = true
			keywords = append(keywords, keyword)
		}
	}

	for _, child := range completionTree[key] {
		if strings.HasPrefix(child, "<") {
			acceptsValue = true
			continue
		}
		add(child)
	}

	if isFloofOSHelpTopic(prefix) {
		level := inspectHelp(key)
		for keyword := range level.keywords {
			add(keyword)
		}
		acceptsValue = acceptsValue || level.expectsValue
	}

	return keywords, acceptsValue
}

func matchKeyword(keywords []string, token string) (string, []string) {
	var candidates []string

	for _, keyword := range keywords {
		if keyword == token {
			return token, nil
		}
		if strings.HasPrefix(keyword, token) {
			candidates = append(candidates, keyword)
		}
	}

	if len(candidates) == 0 {
		return "", nil
	}

	sort.Strings(candidates)
	for _, candidate := range candidates {
		if !strings.HasPrefix(candidate, candidates[0]) {
			return "", candidates
		}
	}

	return candidates[0], nil
}

func matchTiered(primary, secondary []string, token string) (string, []string) {
	for _, keyword := range secondary {
		if keyword == token {
			return token, nil
		}
	}
	if match, candidates := matchKeyword(primary, token); match != "" || len(candidates) > 0 {
		return match, candidates
	}
	return matchKeyword(secondary, token)
}

func expandTokens(tokens []string) ([]string, []string) {
	expanded := append([]string{}, tokens...)

	for index, token := range expanded {
		keywords, acceptsValue := commandChoices(expanded[:index])
		vppWords := vppTree[strings.Join(expanded[:index], " ")]
		if index == 0 {
			vppWords = vppRootWords()
		}
		match, candidates := matchTiered(keywords, vppWords, token)

		switch {
		case match != "":
			expanded[index] = match
		case len(candidates) > 0:
			return expanded, candidates
		case !acceptsValue:
			return expanded, nil
		}
	}

	return expanded, nil
}

func expandCommand(line string) (string, []string) {
	trimmed := strings.TrimSpace(line)
	wantsHelp := strings.HasSuffix(trimmed, " ?")

	body := trimmed
	if wantsHelp {
		body = strings.TrimSpace(strings.TrimSuffix(trimmed, "?"))
	}
	if body == "" || body == "?" {
		return trimmed, nil
	}

	expanded, ambiguous := expandTokens(config.Tokenize(body))

	result := strings.Join(expanded, " ")
	if wantsHelp {
		result += " ?"
	}
	return result, ambiguous
}

func resolveCommand(line string) (string, bool) {
	expanded, ambiguous := expandCommand(line)
	if len(ambiguous) > 0 {
		fmt.Printf("Ambiguous command: '%s' could be %s\n", strings.TrimSpace(line), strings.Join(ambiguous, ", "))
		return "", false
	}
	return expanded, true
}
