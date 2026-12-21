// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/parse"
)

// Sample is one capture to write under Dir.
// Name is the filename suffix (letters, digits, and hyphens). Source is
// the one-line note stored after "# source:". Body is the raw command
// output or the raw syslog message, before redaction.
type Sample struct {
	Dir       string
	Name      string
	Source    string
	Profile   string
	Hostnames []string
	Usernames []string
	Force     bool
	Body      []byte
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// WriteProfile splits one SSH OS profile poll and writes one input file
// per section. A parser error or a secret leaves the directory unchanged.
func (s Sample) WriteProfile() ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	sections, err := ssh.PollSections(s.Profile)
	if err != nil {
		return nil, err
	}
	_, _, batched, err := ssh.PollCommand(s.Profile)
	if err != nil {
		return nil, err
	}
	parts := map[string][]byte{}
	if batched {
		parts = ssh.Split(s.Body, sections)
	} else if len(sections) == 1 {
		parts[sections[0].Name] = s.Body
	}
	files := make([]pending, 0, len(sections))
	for _, section := range sections {
		body, ok := parts[section.Name]
		if !ok || len(bytes.TrimSpace(body)) == 0 {
			return nil, fmt.Errorf("capture: profile %s missing %s", s.Profile, section.Name)
		}
		clean, err := s.clean(body)
		if err != nil {
			return nil, err
		}
		if err := ssh.ParseSection(section.Name, clean); err != nil {
			return nil, fmt.Errorf("capture: %s: %w", section.Name, err)
		}
		base, err := sectionBase(section.Name)
		if err != nil {
			return nil, err
		}
		files = append(files, pending{
			path: filepath.Join(s.Dir, base+"-"+s.Name+".input"),
			body: clean,
		})
	}
	return commit(files, s.Source, s.opt(), s.Force)
}

// WriteSmart writes one smartctl JSON document. The filename is
// smart-ata-<name> or smart-nvme-<name>, matching the fuzz seed glob.
func (s Sample) WriteSmart() ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	clean, err := s.clean(s.Body)
	if err != nil {
		return nil, err
	}
	if _, err := parse.ParseSmartctl(clean); err != nil {
		return nil, fmt.Errorf("capture: smartctl: %w", err)
	}
	kind := "ata"
	if bytes.Contains(clean, []byte("nvme_smart_health_information_log")) {
		kind = "nvme"
	}
	return commit([]pending{{
		path: filepath.Join(s.Dir, "smart-"+kind+"-"+s.Name+".input"),
		body: clean,
	}}, s.Source, s.opt(), s.Force)
}

// WriteSyslog writes one received syslog message.
func (s Sample) WriteSyslog() ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	clean, err := s.clean(s.Body)
	if err != nil {
		return nil, err
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	if _, err := parse.ParseSyslog(clean, now); err != nil {
		return nil, fmt.Errorf("capture: syslog: %w", err)
	}
	return commit([]pending{{
		path: filepath.Join(s.Dir, "syslog-"+s.Name+".input"),
		body: clean,
	}}, s.Source, s.opt(), s.Force)
}

func (s Sample) ready() error {
	if s.Dir == "" {
		return fmt.Errorf("capture: empty directory")
	}
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("capture: name %q", s.Name)
	}
	if strings.TrimSpace(s.Source) == "" {
		return fmt.Errorf("capture: empty source")
	}
	if strings.ContainsAny(s.Source, "\r\n") {
		return fmt.Errorf("capture: source must be one line")
	}
	return nil
}

func (s Sample) opt() Options {
	return Options{Hostnames: s.Hostnames, Usernames: s.Usernames}
}

func (s Sample) clean(body []byte) ([]byte, error) {
	return Sanitize(body, s.opt())
}

func sectionBase(name string) (string, error) {
	switch name {
	case "loadavg":
		return "loadavg", nil
	case "stat":
		return "proc-stat", nil
	case "meminfo":
		return "meminfo", nil
	case "netdev":
		return "netdev", nil
	case "df":
		return "df", nil
	case "sysctl":
		return "sysctl", nil
	case "vmstat":
		return "vmstat", nil
	case "netstat":
		return "netstat", nil
	case "cim":
		return "cim", nil
	default:
		return "", fmt.Errorf("capture: section %s", name)
	}
}

type pending struct {
	path string
	body []byte
}

func commit(files []pending, source string, opt Options, force bool) ([]string, error) {
	src, err := Sanitize([]byte(source), opt)
	if err != nil {
		return nil, err
	}
	note := strings.TrimSpace(string(src))
	if note == "" || strings.ContainsAny(note, "\r\n") {
		return nil, fmt.Errorf("capture: source is empty after redaction")
	}
	header := "# source: " + note + "\n"
	for _, file := range files {
		if !force {
			if _, err := os.Stat(file.path); err == nil {
				return nil, fmt.Errorf("capture: %s exists (pass --force to replace it)", file.path)
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(files[0].path), 0o755); err != nil {
		return nil, err
	}
	written := make([]string, 0, len(files))
	prior := make([]savedFile, 0, len(files))
	for _, file := range files {
		saved, err := snapshotFile(file.path)
		if err != nil {
			restoreFiles(prior)
			return nil, err
		}
		payload := append([]byte(header), file.body...)
		if !bytes.HasSuffix(payload, []byte("\n")) {
			payload = append(payload, '\n')
		}
		if err := os.WriteFile(file.path, payload, 0o644); err != nil {
			restoreFile(saved)
			restoreFiles(prior)
			return nil, err
		}
		written = append(written, file.path)
		prior = append(prior, saved)
	}
	return written, nil
}

// savedFile is the on-disk state of a golden before commit overwrites it.
// Rollback restores that state so --force cannot delete a previous input.
type savedFile struct {
	path    string
	existed bool
	dir     bool
	data    []byte
	mode    os.FileMode
}

func snapshotFile(path string) (savedFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return savedFile{path: path}, nil
		}
		return savedFile{}, err
	}
	if info.IsDir() {
		return savedFile{path: path, dir: true}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return savedFile{}, err
	}
	return savedFile{
		path:    path,
		existed: true,
		data:    data,
		mode:    info.Mode().Perm(),
	}, nil
}

func restoreFiles(files []savedFile) {
	for i := len(files) - 1; i >= 0; i-- {
		restoreFile(files[i])
	}
}

func restoreFile(file savedFile) {
	if file.dir {
		return
	}
	if file.existed {
		_ = os.WriteFile(file.path, file.data, file.mode)
		return
	}
	_ = os.Remove(file.path)
}
