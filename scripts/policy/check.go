// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

const licenseSHA256 = "edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6"

var (
	jsonFiles = []string{
		"deploy/examples/lan.json",
		"integration/config/config.json",
		"integration/ssh-config.json",
		"integration/smart-ata.json",
		"scripts/tools.json",
		".golangci.json",
	}
	yamlFiles = []string{
		"compose.yaml",
		"compose.dev.yaml",
		"compose.dev.host.yaml",
		"integration/compose.yaml",
		"integration/compose.ssh.yaml",
		".github/workflows/ci.yml",
		".github/workflows/docker.yml",
		".github/workflows/nightly.yml",
		".github/workflows/tag.yml",
		".github/workflows/mutation.yml",
	}
	configLoads = []string{
		"deploy/examples/lan.json",
		"integration/config/config.json",
		"integration/ssh-config.json",
	}
	branchRE = regexp.MustCompile(`^(?:[a-z0-9]+/)?([0-9]{4})-[a-z0-9]+(?:-[a-z0-9]+)*$`)
	tagRE    = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`)
	docRE    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}-[a-z0-9-]+\.md$`)
	usesRE   = regexp.MustCompile(`(?m)^\s*uses:\s*(\S+)`)
	fromRE   = regexp.MustCompile(`(?m)^FROM\s+(?:--platform=\S+\s+)?(\S+)`)
)

type result struct {
	needsApproval   bool
	approvalReasons []string
	reports         []string
}

type eventFile struct {
	PullRequest *struct {
		Number int    `json:"number"`
		Body   string `json:"body"`
		Head   struct {
			Ref string `json:"ref"`
		} `json:"head"`
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	} `json:"pull_request"`
}

func checkAll(root string, getenv func(string) string) (result, error) {
	var res result
	if err := checkPrettyJSON(root); err != nil {
		return res, err
	}
	if err := checkYAML(root); err != nil {
		return res, err
	}
	if err := checkLicense(root); err != nil {
		return res, err
	}
	if err := checkVersionDefault(root); err != nil {
		return res, err
	}
	if err := checkConfigs(root); err != nil {
		return res, err
	}
	if err := checkCLI(root); err != nil {
		return res, err
	}
	base := baseRef(root, getenv)
	if base != "" {
		reasons, err := approvalReasons(root, base)
		if err != nil {
			return res, err
		}
		if len(reasons) > 0 {
			res.needsApproval = true
			res.approvalReasons = reasons
		}
		reports, err := versionBumpReports(root, base)
		if err != nil {
			return res, err
		}
		res.reports = reports
	}
	if getenv("GITHUB_EVENT_NAME") == "pull_request" {
		ev, err := readEvent(getenv("GITHUB_EVENT_PATH"))
		if err != nil {
			return res, err
		}
		if err := checkPR(root, ev, base); err != nil {
			return res, err
		}
	}
	if getenv("GITHUB_REF_TYPE") == "tag" {
		if err := checkTag(root, getenv("GITHUB_REF_NAME")); err != nil {
			return res, err
		}
	}
	return res, nil
}

func checkPrettyJSON(root string) error {
	files, err := scopedJSON(root)
	if err != nil {
		return err
	}
	for _, rel := range files {
		path := filepath.Join(root, rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		if err := prettyJSON(data); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
	}
	return nil
}

func prettyJSON(data []byte) error {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return fmt.Errorf("JSON must end with a newline")
	}
	if bytes.Contains(data, []byte("\t")) {
		return fmt.Errorf("JSON must use spaces, not tabs")
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	minIndent := 0
	multiline := bytes.Contains(data[:len(data)-1], []byte("\n"))
	for _, line := range bytes.Split(data[:len(data)-1], []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		trim := bytes.TrimLeft(line, " ")
		indent := len(line) - len(trim)
		if indent%2 != 0 {
			return fmt.Errorf("JSON indent must be two spaces")
		}
		if indent > 0 && (minIndent == 0 || indent < minIndent) {
			minIndent = indent
		}
	}
	if !multiline {
		return fmt.Errorf("JSON must be pretty-printed")
	}
	if minIndent != 0 && minIndent != 2 {
		return fmt.Errorf("JSON must be pretty-printed with two-space indent")
	}
	return nil
}

func scopedJSON(root string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(rel string) {
		if seen[rel] {
			return
		}
		seen[rel] = true
		out = append(out, rel)
	}
	for _, rel := range jsonFiles {
		add(rel)
	}
	for _, dir := range []string{"deploy", "integration", "scripts"} {
		err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if info.IsDir() {
				if info.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".json") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			add(filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func checkYAML(root string) error {
	files, err := scopedYAML(root)
	if err != nil {
		return err
	}
	for _, rel := range files {
		path := filepath.Join(root, rel)
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("%s: %w", rel, err)
		}
		trim := bytes.TrimSpace(data)
		if len(trim) > 0 && (trim[0] == '{' || trim[0] == '[') {
			return fmt.Errorf("%s: Compose and workflow files must stay YAML", rel)
		}
	}
	for _, rel := range []string{"compose.json", ".github/workflows/ci.json"} {
		if _, err := os.Stat(filepath.Join(root, rel)); err == nil {
			return fmt.Errorf("%s: Compose and workflow files must stay YAML", rel)
		}
	}
	return nil
}

func scopedYAML(root string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(rel string) {
		if seen[rel] {
			return
		}
		seen[rel] = true
		out = append(out, rel)
	}
	for _, rel := range yamlFiles {
		add(rel)
	}
	for _, dir := range []string{".", "integration", ".github/workflows"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
				continue
			}
			if dir == "." && !strings.HasPrefix(name, "compose") {
				continue
			}
			rel := name
			if dir != "." {
				rel = dir + "/" + name
			}
			add(rel)
		}
	}
	return out, nil
}

func checkLicense(root string) error {
	data, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != licenseSHA256 {
		return fmt.Errorf("LICENSE hash changed")
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		return err
	}
	if !bytes.Contains(readme, []byte("GPL-2.0-only")) {
		return fmt.Errorf("README must mention GPL-2.0-only")
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			base := info.Name()
			if base == ".git" || base == "devicepb" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Contains(src, []byte("SPDX-License-Identifier: GPL-2.0-only")) {
			rel, _ := filepath.Rel(root, path)
			return fmt.Errorf("%s: missing SPDX-License-Identifier: GPL-2.0-only", rel)
		}
		return nil
	})
}

func checkVersionDefault(root string) error {
	src, err := os.ReadFile(filepath.Join(root, "internal/version/version.go"))
	if err != nil {
		return err
	}
	if !bytes.Contains(src, []byte(`Version = "dev"`)) {
		return fmt.Errorf("internal/version.Version default must be dev")
	}
	docker, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		return err
	}
	if !bytes.Contains(docker, []byte("ARG VERSION=dev")) {
		return fmt.Errorf("dockerfile ARG VERSION must default to dev")
	}
	return nil
}

func checkConfigs(root string) error {
	for _, rel := range configLoads {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		cfg, err := config.Unmarshal(data)
		if err != nil {
			return fmt.Errorf("%s: load: %w", rel, err)
		}
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("%s: validate: %w", rel, err)
		}
	}
	return nil
}

func checkCLI(root string) error {
	golden, err := os.ReadFile(filepath.Join(root, "scripts/policy/testdata/cli.golden"))
	if err != nil {
		return err
	}
	got, err := cliUsage(root)
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(golden)) {
		return fmt.Errorf("CLI usage does not match scripts/policy/testdata/cli.golden")
	}
	return nil
}

func cliUsage(root string) ([]byte, error) {
	var out bytes.Buffer
	cmds := [][]string{
		{"run", "./cmd/barnacle", "nope"},
		{"run", "./cmd/barnacle", "check", "--help"},
		{"run", "./cmd/barnacle", "capture", "--help"},
	}
	for _, args := range cmds {
		cmd := exec.Command("go", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
		b, err := cmd.CombinedOutput()
		text := string(b)
		text = strings.ReplaceAll(text, "exit status 1\n", "")
		text = strings.ReplaceAll(text, "exit status 2\n", "")
		var kept []string
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "go: ") {
				continue
			}
			kept = append(kept, line)
		}
		out.WriteString(strings.Join(kept, "\n"))
		if err != nil && !strings.Contains(text, "usage:") && !strings.Contains(text, "barnacle capture") {
			return nil, fmt.Errorf("cli: %v\n%s", err, b)
		}
	}
	return out.Bytes(), nil
}

func baseRef(root string, getenv func(string) string) string {
	if v := getenv("POLICY_BASE"); v != "" {
		return v
	}
	if getenv("GITHUB_EVENT_NAME") != "pull_request" {
		return ""
	}
	cmd := exec.Command("git", "merge-base", "HEAD", "origin/main")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		cmd = exec.Command("git", "rev-parse", "HEAD~1")
		cmd.Dir = root
		out, err = cmd.Output()
		if err != nil {
			return ""
		}
	}
	return strings.TrimSpace(string(out))
}

func approvalReasons(root, base string) ([]string, error) {
	var reasons []string
	headMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	baseMod, err := gitShow(root, base, "go.mod")
	if err != nil {
		return nil, err
	}
	for _, item := range newGoModItems(string(baseMod), string(headMod)) {
		reasons = append(reasons, "new go.mod entry "+item)
	}
	headSum, _ := os.ReadFile(filepath.Join(root, "go.sum"))
	baseSum, err := gitShow(root, base, "go.sum")
	if err != nil {
		return nil, err
	}
	for _, item := range newSumModules(string(baseSum), string(headSum)) {
		reasons = append(reasons, "new go.sum module "+item)
	}
	headTools, err := os.ReadFile(filepath.Join(root, "scripts/tools.json"))
	if err != nil {
		return nil, err
	}
	baseTools, err := gitShow(root, base, "scripts/tools.json")
	if err != nil {
		return nil, err
	}
	for _, item := range newJSONPins(baseTools, headTools) {
		reasons = append(reasons, "new scripts/tools.json pin "+item)
	}
	headUses, headImages, err := workflowRefs(root, "")
	if err != nil {
		return nil, err
	}
	baseUses, baseImages, err := workflowRefs(root, base)
	if err != nil {
		return nil, err
	}
	for _, item := range added(baseUses, headUses) {
		reasons = append(reasons, "new GitHub Action "+item)
	}
	for _, item := range added(baseImages, headImages) {
		reasons = append(reasons, "new base image "+item)
	}
	headDocker, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		return nil, err
	}
	baseDocker, err := gitShow(root, base, "Dockerfile")
	if err != nil {
		return nil, err
	}
	for _, item := range newMatches(fromRE, string(baseDocker), string(headDocker)) {
		reasons = append(reasons, "new base image "+item)
	}
	headGolden, err := os.ReadFile(filepath.Join(root, "scripts/policy/testdata/cli.golden"))
	if err != nil {
		return nil, err
	}
	baseGolden, err := gitShow(root, base, "scripts/policy/testdata/cli.golden")
	if err == nil && !bytes.Equal(bytes.TrimSpace(headGolden), bytes.TrimSpace(baseGolden)) {
		reasons = append(reasons, "CLI golden changed")
	}
	return reasons, nil
}

func workflowRefs(root, base string) (map[string]bool, map[string]bool, error) {
	uses := map[string]bool{}
	images := map[string]bool{}
	var files []string
	if base == "" {
		listed, err := scopedYAML(root)
		if err != nil {
			return nil, nil, err
		}
		for _, rel := range listed {
			if strings.HasPrefix(rel, ".github/workflows/") {
				files = append(files, rel)
			}
		}
	} else {
		cmd := exec.Command("git", "ls-tree", "-r", "--name-only", base, ".github/workflows")
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			return nil, nil, err
		}
		for _, rel := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if rel != "" {
				files = append(files, rel)
			}
		}
	}
	for _, rel := range files {
		var data []byte
		var err error
		if base == "" {
			data, err = os.ReadFile(filepath.Join(root, rel))
		} else {
			data, err = gitShow(root, base, rel)
		}
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, err
		}
		for item := range matchSet(usesRE, string(data)) {
			uses[item] = true
		}
		for item := range matchSet(fromRE, string(data)) {
			images[item] = true
		}
	}
	return uses, images, nil
}

func versionBumpReports(root, base string) ([]string, error) {
	headMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	baseMod, err := gitShow(root, base, "go.mod")
	if err != nil {
		return nil, err
	}
	baseVer := parseGoModVersions(string(baseMod))
	headVer := parseGoModVersions(string(headMod))
	var reports []string
	for mod, ver := range headVer {
		old, ok := baseVer[mod]
		if ok && old != ver {
			reports = append(reports, "version bump "+mod+" "+old+" -> "+ver)
		}
	}
	return reports, nil
}

func parseGoModVersions(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") || line == "require (" || line == ")" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "require" {
			out[fields[1]] = fields[2]
			continue
		}
		if len(fields) >= 2 && !strings.HasPrefix(fields[0], "module") && !strings.HasPrefix(fields[0], "go") && !strings.HasPrefix(fields[0], "replace") && !strings.HasPrefix(fields[0], "tool") && !strings.HasPrefix(fields[0], "exclude") && !strings.HasPrefix(fields[0], "retract") {
			out[fields[0]] = fields[1]
		}
	}
	return out
}

func gitShow(root, base, rel string) ([]byte, error) {
	cmd := exec.Command("git", "show", base+":"+rel)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return out, nil
}

func newGoModItems(base, head string) []string {
	return added(parseGoMod(base), parseGoMod(head))
}

func parseGoMod(text string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") || line == "require (" || line == ")" || strings.HasPrefix(line, "module ") || strings.HasPrefix(line, "go ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "require", "replace", "tool":
			if len(fields) >= 2 {
				out[fields[0]+" "+fields[1]] = true
			}
		default:
			if strings.Contains(line, "=>") {
				out["replace "+fields[0]] = true
				continue
			}
			if len(fields) >= 2 && !strings.HasPrefix(fields[0], "exclude") && !strings.HasPrefix(fields[0], "retract") {
				out["require "+fields[0]] = true
			}
		}
	}
	return out
}

func newSumModules(base, head string) []string {
	return added(parseSum(base), parseSum(head))
}

func parseSum(text string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 1 {
			out[fields[0]] = true
		}
	}
	return out
}

func newJSONPins(base, head []byte) []string {
	return added(parsePins(base), parsePins(head))
}

func parsePins(data []byte) map[string]bool {
	out := map[string]bool{}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return out
	}
	for k, v := range raw {
		out[fmt.Sprintf("%s=%v", k, v)] = true
	}
	return out
}

func newMatches(re *regexp.Regexp, base, head string) []string {
	return added(matchSet(re, base), matchSet(re, head))
}

func matchSet(re *regexp.Regexp, text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		out[m[1]] = true
	}
	return out
}

func added(base, head map[string]bool) []string {
	var out []string
	for item := range head {
		if !base[item] {
			out = append(out, item)
		}
	}
	return out
}

func readEvent(path string) (eventFile, error) {
	var ev eventFile
	if path == "" {
		return ev, fmt.Errorf("GITHUB_EVENT_PATH is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ev, err
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		return ev, err
	}
	if ev.PullRequest == nil {
		return ev, fmt.Errorf("event has no pull_request")
	}
	return ev, nil
}

func checkPR(root string, ev eventFile, base string) error {
	pr := ev.PullRequest
	if err := checkBranch(pr.Head.Ref, pr.Number); err != nil {
		return err
	}
	if err := checkBody(pr.Body); err != nil {
		return err
	}
	if err := checkNeedsReview(pr.Labels); err != nil {
		return err
	}
	return checkDocs(root, pr.Body, base)
}

func checkBranch(head string, number int) error {
	m := branchRE.FindStringSubmatch(head)
	if m == nil {
		return fmt.Errorf("branch %q must be NNNN-kebab-slug", head)
	}
	want := fmt.Sprintf("%04d", number)
	if m[1] != want {
		return fmt.Errorf("branch %q number %s does not match PR %s", head, m[1], want)
	}
	return nil
}

func checkBody(body string) error {
	low := strings.ToLower(body)
	if strings.Contains(low, "docs-only") && strings.Contains(low, "coverage unchanged") {
		return nil
	}
	if strings.Contains(low, "coverage") && strings.Contains(low, "before") && strings.Contains(low, "after") && (strings.Contains(low, "touched") || strings.Contains(low, "package")) {
		return nil
	}
	return fmt.Errorf("PR body must state overall coverage before and after plus touched packages")
}

func checkNeedsReview(labels []struct {
	Name string `json:"name"`
}) error {
	for _, l := range labels {
		if l.Name == "needs-review" {
			return nil
		}
	}
	return fmt.Errorf("PR must be labeled needs-review")
}

func checkDocs(root, body, base string) error {
	if base == "" {
		return nil
	}
	cmd := exec.Command("git", "diff", "--name-only", base, "HEAD")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git diff: %w", err)
	}
	for _, rel := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if rel == "" {
			continue
		}
		if strings.HasPrefix(rel, "docs/research/") {
			name := strings.TrimPrefix(rel, "docs/research/")
			if !docRE.MatchString(name) {
				return fmt.Errorf("%s: research notes must be docs/research/YYYY-MM-DD-topic.md", rel)
			}
			if !strings.Contains(body, rel) {
				return fmt.Errorf("PR body must link %s", rel)
			}
		}
		if strings.HasPrefix(rel, "docs/specs/") {
			name := strings.TrimPrefix(rel, "docs/specs/")
			if !docRE.MatchString(name) {
				return fmt.Errorf("%s: specs must be docs/specs/YYYY-MM-DD-topic.md", rel)
			}
		}
	}
	return nil
}

func checkTag(root, name string) error {
	if !tagRE.MatchString(name) {
		return fmt.Errorf("tag %q must be vMAJOR.MINOR.PATCH with optional prerelease", name)
	}
	cmd := exec.Command("git", "cat-file", "-t", name)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("tag %q: %w", name, err)
	}
	if strings.TrimSpace(string(out)) != "tag" {
		return fmt.Errorf("tag %q must be annotated", name)
	}
	return nil
}
