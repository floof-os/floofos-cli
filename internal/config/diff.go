/*
 * FloofOS - Fast Line-rate Offload On Fabric Operating System
 * Copyright (C) 2025 FloofOS Networks <dev@floofos.io>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License.
 */

package config

import (
	"sort"
	"strings"
)

type ChangeKind int

const (
	ChangeAdded ChangeKind = iota
	ChangeRemoved
	ChangeModified
)

type Change struct {
	Kind ChangeKind
	Key  string
	Old  string
	New  string
}

func index(statements []string) (map[string]string, []string) {
	byKey := make(map[string]string, len(statements))
	var keys []string

	for _, statement := range statements {
		tokens := Tokenize(statement)
		if len(tokens) == 0 {
			continue
		}

		normalized := statement
		if joinedLength(tokens) != len(statement) {
			normalized = strings.Join(tokens, " ")
		}

		key := keyFromTokens(tokens)
		if _, seen := byKey[key]; !seen {
			keys = append(keys, key)
		}
		byKey[key] = normalized
	}

	return byKey, keys
}

func Diff(active, candidate []string) []Change {
	activeByKey, activeKeys := index(active)
	candidateByKey, candidateKeys := index(candidate)

	seen := make(map[string]bool, len(activeKeys)+len(candidateKeys))
	var keys []string

	for _, key := range append(append([]string{}, activeKeys...), candidateKeys...) {
		if seen[key] {
			continue
		}
		seen[key] = true
		keys = append(keys, key)
	}

	sort.Strings(keys)

	var changes []Change
	for _, key := range keys {
		before, inActive := activeByKey[key]
		after, inCandidate := candidateByKey[key]

		switch {
		case inActive && inCandidate:
			if before != after {
				changes = append(changes, Change{Kind: ChangeModified, Key: key, Old: before, New: after})
			}
		case inActive:
			changes = append(changes, Change{Kind: ChangeRemoved, Key: key, Old: before})
		case inCandidate:
			changes = append(changes, Change{Kind: ChangeAdded, Key: key, New: after})
		}
	}

	return changes
}

func Count(active, candidate []string) int {
	return len(Diff(active, candidate))
}

func Render(changes []Change) string {
	var builder strings.Builder

	for _, change := range changes {
		switch change.Kind {
		case ChangeModified:
			builder.WriteString("-  " + change.Old + "\n")
			builder.WriteString("+  " + change.New + "\n")
		case ChangeRemoved:
			builder.WriteString("-  " + change.Old + "\n")
		case ChangeAdded:
			builder.WriteString("+  " + change.New + "\n")
		}
	}

	return builder.String()
}

func Apply(statements []string, statement string) []string {
	normalized := Normalize(statement)
	if normalized == "" {
		return statements
	}

	key := Key(normalized)
	for position, existing := range statements {
		if Key(Normalize(existing)) != key {
			continue
		}
		updated := append([]string{}, statements...)
		updated[position] = normalized
		return updated
	}

	return append(append([]string{}, statements...), normalized)
}

func Rebase(active, candidate, running []string) []string {
	removed, changed := map[string]bool{}, map[string]bool{}
	for _, change := range Diff(active, candidate) {
		if change.Kind == ChangeRemoved {
			removed[change.Key] = true
		} else {
			changed[change.Key] = true
		}
	}

	var rebased []string
	for _, statement := range running {
		if normalized := Normalize(statement); normalized != "" && !removed[Key(normalized)] {
			rebased = append(rebased, normalized)
		}
	}
	for _, statement := range candidate {
		if normalized := Normalize(statement); normalized != "" && changed[Key(normalized)] {
			rebased = Apply(rebased, normalized)
		}
	}
	return rebased
}

func Remove(statements []string, deleteStatement string) []string {
	tokens := Tokenize(deleteStatement)
	if len(tokens) < 2 {
		return statements
	}

	target := strings.Join(tokens[1:], " ")
	prefixes := []string{"set " + target, "create " + target}

	kept := make([]string, 0, len(statements))
	for _, existing := range statements {
		normalized := Normalize(existing)
		if matchesAnyPrefix(normalized, prefixes) {
			continue
		}
		kept = append(kept, normalized)
	}

	return kept
}

func matchesAnyPrefix(statement string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if statement == prefix || strings.HasPrefix(statement, prefix+" ") {
			return true
		}
	}
	return false
}

func DeleteForm(statement string) string {
	tokens := Tokenize(Key(statement))
	if len(tokens) < 2 {
		return ""
	}

	if tokens[0] == "create" && len(tokens) >= 3 {
		return "delete " + strings.Join(tokens[1:3], " ")
	}

	return "delete " + strings.Join(tokens[1:], " ")
}
