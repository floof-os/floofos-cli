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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

const CandidateFile = "/var/lib/floofctl/config.candidate.json"

type Session struct {
	path      string
	active    []string
	candidate []string
	open      bool
	inherited bool
}

type persistedSession struct {
	Version   int      `json:"version"`
	Active    []string `json:"active"`
	Candidate []string `json:"candidate"`
}

func NewSession(path string) *Session {
	if path == "" {
		path = CandidateFile
	}
	return &Session{path: path}
}

func (s *Session) Begin(active []string) {
	if s.open {
		s.candidate = Rebase(s.active, s.candidate, active)
	}
	s.active = append([]string{}, active...)

	if !s.open {
		s.load()
	}

	if s.candidate == nil {
		s.candidate = append([]string{}, active...)
	}

	s.open = true
	s.persist()
}

func (s *Session) Open() bool {
	return s.open
}

func (s *Session) Active() []string {
	return append([]string{}, s.active...)
}

func (s *Session) Candidate() []string {
	return append([]string{}, s.candidate...)
}

func (s *Session) Stage(statement string) {
	if !s.open {
		return
	}

	tokens := Tokenize(statement)
	if len(tokens) == 0 {
		return
	}

	if tokens[0] == "delete" {
		s.candidate = Remove(s.candidate, statement)
	} else {
		s.candidate = Apply(s.candidate, statement)
	}

	s.inherited = false
	s.persist()
}

func (s *Session) Changes() []Change {
	return Diff(s.active, s.candidate)
}

func (s *Session) Count() int {
	return len(s.Changes())
}

func (s *Session) Compare() string {
	return Render(s.Changes())
}

func (s *Session) Discard() {
	s.candidate = append([]string{}, s.active...)
	s.inherited = false
	s.persist()
}

func (s *Session) Replace(candidate []string) {
	s.candidate = append([]string{}, candidate...)
	s.inherited = false
	s.persist()
}

func (s *Session) Committed(active []string) {
	s.active = append([]string{}, active...)
	s.candidate = append([]string{}, active...)
	s.inherited = false
	s.persist()
}

func (s *Session) Close() {
	s.open = false
	s.active = nil
	s.candidate = nil
	os.Remove(s.path)
}

func (s *Session) load() {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return
	}

	var stored persistedSession
	if err := json.Unmarshal(data, &stored); err != nil {
		return
	}

	if len(stored.Candidate) == 0 {
		return
	}
	candidate := Rebase(stored.Active, stored.Candidate, s.active)
	if len(Diff(s.active, candidate)) > 0 {
		s.candidate = candidate
		s.inherited = true
	}
}

func (s *Session) Inherited() bool {
	return s.inherited
}

func (s *Session) persist() {
	if err := os.MkdirAll(filepath.Dir(s.path), 0755); err != nil {
		return
	}

	data, err := json.MarshalIndent(persistedSession{
		Version:   1,
		Active:    s.active,
		Candidate: s.candidate,
	}, "", "  ")
	if err != nil {
		return
	}

	os.WriteFile(s.path, data, 0600)
}

func IsConfigStatement(statement string) bool {
	tokens := Tokenize(statement)
	if len(tokens) == 0 {
		return false
	}

	switch tokens[0] {
	case "set", "create", "delete":
		return true
	}

	return false
}

func StatementSection(statement string) string {
	tokens := Tokenize(statement)
	if len(tokens) < 2 {
		return ""
	}
	return strings.Join(tokens[:2], " ")
}
