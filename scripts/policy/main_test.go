// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrettyJSON(t *testing.T) {
	t.Parallel()
	if err := prettyJSON([]byte("{\n  \"a\": 1\n}\n")); err != nil {
		t.Fatal(err)
	}
	if err := prettyJSON([]byte("{\"a\":1}\n")); err == nil {
		t.Fatal("compact JSON should fail")
	}
	if err := prettyJSON([]byte("{\n  \"a\": 1\n}")); err == nil {
		t.Fatal("missing newline should fail")
	}
	if err := prettyJSON([]byte("{\n\t\"a\": 1\n}\n")); err == nil {
		t.Fatal("tab indent should fail")
	}
	if err := prettyJSON([]byte("{\n    \"a\": 1\n}\n")); err == nil {
		t.Fatal("four-space indent should fail")
	}
}

func TestBranch(t *testing.T) {
	t.Parallel()
	if err := checkBranch("0322-rules-to-checks", 322); err != nil {
		t.Fatal(err)
	}
	if err := checkBranch("cursor/0322-rules-to-checks", 322); err != nil {
		t.Fatal(err)
	}
	if err := checkBranch("planted-bugs", 322); err == nil {
		t.Fatal("missing number should fail")
	}
	if err := checkBranch("0321-rules-to-checks", 322); err == nil {
		t.Fatal("wrong number should fail")
	}
}

func TestBodyAndLabel(t *testing.T) {
	t.Parallel()
	if err := checkBody("Docs-only. Coverage unchanged."); err != nil {
		t.Fatal(err)
	}
	if err := checkBody("Coverage before 95.1% after 95.1%. Touched packages: scripts/policy."); err != nil {
		t.Fatal(err)
	}
	if err := checkBody("no coverage here"); err == nil {
		t.Fatal("missing coverage should fail")
	}
	labels := []struct {
		Name string `json:"name"`
	}{{Name: "needs-review"}}
	if err := checkNeedsReview(labels); err != nil {
		t.Fatal(err)
	}
	if err := checkNeedsReview(nil); err == nil {
		t.Fatal("missing label should fail")
	}
}

func TestGoModAndPins(t *testing.T) {
	t.Parallel()
	base := "module example.com/x\n\ngo 1.27.5\n\nrequire github.com/a/b v1.0.0\n"
	head := base + "require github.com/google/uuid v1.6.0\n"
	got := newGoModItems(base, head)
	if len(got) != 1 || got[0] != "require github.com/google/uuid" {
		t.Fatalf("got %v", got)
	}
	bumped := "module example.com/x\n\ngo 1.27.5\n\nrequire github.com/a/b v1.0.1\n"
	if got := newGoModItems(base, bumped); len(got) != 0 {
		t.Fatalf("bump should not count as new: %v", got)
	}
	pins := newJSONPins([]byte("{\n  \"golangciLint\": \"v2.16.0\"\n}\n"), []byte("{\n  \"golangciLint\": \"v2.16.0\",\n  \"gremlins\": \"v0.10.2\"\n}\n"))
	if len(pins) != 1 {
		t.Fatalf("pins %v", pins)
	}
}

func TestRepoChecks(t *testing.T) {
	root := repoRoot(t)
	if err := checkPrettyJSON(root); err != nil {
		t.Fatal(err)
	}
	if err := checkYAML(root); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(root); err != nil {
		t.Fatal(err)
	}
	if err := checkVersionDefault(root); err != nil {
		t.Fatal(err)
	}
	if err := checkConfigs(root); err != nil {
		t.Fatal(err)
	}
	if err := checkCLI(root); err != nil {
		t.Fatal(err)
	}
}

func TestLicenseFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("nope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("GPL-2.0-only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(dir); err == nil {
		t.Fatal("changed LICENSE should fail")
	}
}

func TestYAMLFailure(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range yamlFiles {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		body := "name: ok\n"
		if rel == "compose.yaml" {
			body = "{\"services\":{}}\n"
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkYAML(dir); err == nil {
		t.Fatal("JSON compose should fail")
	}
}

func TestVersionFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "internal/version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "internal/version/version.go"), []byte("Version = \"latest\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("ARG VERSION=dev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkVersionDefault(dir); err == nil {
		t.Fatal("non-dev default should fail")
	}
}

func TestTagName(t *testing.T) {
	t.Parallel()
	if tagRE.MatchString("v1.2.3") && tagRE.MatchString("v1.2.3-rc.1") {
		return
	}
	t.Fatal("valid tags rejected")
}

func TestTagRejects(t *testing.T) {
	t.Parallel()
	if tagRE.MatchString("v1.0") || tagRE.MatchString("1.0.0") {
		t.Fatal("invalid tag accepted")
	}
}

func TestRunUsage(t *testing.T) {
	if code := run([]string{"tag"}, os.Stdout, os.Stderr, func(string) string { return "" }); code != 2 {
		t.Fatalf("code %d", code)
	}
	if code := run([]string{"tag", "v1.0"}, os.Stdout, os.Stderr, func(string) string { return "" }); code != 1 {
		t.Fatalf("bad tag code %d", code)
	}
}

func TestCheckAllRepo(t *testing.T) {
	root := repoRoot(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	res, err := checkAll(root, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if res.needsApproval {
		t.Fatalf("unexpected approval: %v", res.approvalReasons)
	}
	if code := run(nil, os.Stdout, os.Stderr, func(string) string { return "" }); code != 0 {
		t.Fatalf("run code %d", code)
	}
}

func TestCheckAllPullRequest(t *testing.T) {
	root := repoRoot(t)
	event := filepath.Join(t.TempDir(), "event.json")
	body := `{
  "pull_request": {
    "number": 322,
    "body": "Coverage before 95.1% after 95.0%. Touched packages: scripts/policy, internal/version.",
    "head": {"ref": "0322-rules-to-checks"},
    "labels": [{"name": "needs-review"}]
  }
}`
	if err := os.WriteFile(event, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	head := exec.Command("git", "rev-parse", "HEAD")
	head.Dir = root
	out, err := head.Output()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"GITHUB_EVENT_NAME": "pull_request",
		"GITHUB_EVENT_PATH": event,
		"POLICY_BASE":       strings.TrimSpace(string(out)),
	}
	if _, err := checkAll(root, func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	env["GITHUB_EVENT_PATH"] = filepath.Join(t.TempDir(), "missing.json")
	if _, err := checkAll(root, func(k string) string { return env[k] }); err == nil {
		t.Fatal("missing event should fail")
	}
	if got := baseRef(root, func(k string) string {
		if k == "POLICY_BASE" {
			return "abc"
		}
		return ""
	}); got != "abc" {
		t.Fatalf("base %q", got)
	}
}

func TestConfigLoadFailure(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range configLoads {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{\n  \"nope\": true\n}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkConfigs(dir); err == nil {
		t.Fatal("invalid config should fail")
	}
}

func TestApprovalAndPR(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/x\n\ngo 1.27.5\n")
	write("go.sum", "")
	write("scripts/tools.json", "{\n  \"golangciLint\": \"v2.16.0\"\n}\n")
	write("scripts/policy/testdata/cli.golden", "usage\n")
	write("Dockerfile", "FROM alpine:3.25\n")
	write(".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v5\n")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init")
	git("add", ".")
	git("commit", "-m", "base")
	baseCmd := exec.Command("git", "rev-parse", "HEAD")
	baseCmd.Dir = dir
	baseOut, err := baseCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimSpace(string(baseOut))

	write("go.mod", "module example.com/x\n\ngo 1.27.5\n\nrequire github.com/google/uuid v1.6.0\n")
	write("go.sum", "github.com/google/uuid v1.6.0 h1:abc=\n")
	write("scripts/tools.json", "{\n  \"golangciLint\": \"v2.16.0\",\n  \"gremlins\": \"v0.10.2\"\n}\n")
	write("scripts/policy/testdata/cli.golden", "changed\n")
	write(".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v5\n      - uses: actions/setup-go@v6\n")
	write("Dockerfile", "FROM alpine:3.26\n")
	git("add", ".")
	git("commit", "-m", "head")

	reasons, err := approvalReasons(dir, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(reasons) < 4 {
		t.Fatalf("reasons %v", reasons)
	}

	event := filepath.Join(dir, "event.json")
	body := `{
  "pull_request": {
    "number": 322,
    "body": "Coverage before 95.1% after 94.2%. Touched packages: scripts/policy.",
    "head": {"ref": "0322-rules-to-checks"},
    "labels": [{"name": "needs-review"}]
  }
}`
	if err := os.WriteFile(event, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ev, err := readEvent(event)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPR(dir, ev, base); err != nil {
		t.Fatal(err)
	}
	if _, err := readEvent(""); err == nil {
		t.Fatal("empty event path should fail")
	}

	out := filepath.Join(dir, "out.txt")
	env := map[string]string{
		"GITHUB_OUTPUT":     out,
		"GITHUB_ACTIONS":    "true",
		"GITHUB_EVENT_NAME": "push",
		"POLICY_BASE":       base,
	}
	// checkAll on this tiny tree fails license and other repo files.
	// Exercise run output writing through a direct GITHUB_OUTPUT path by
	// calling run from the real repo instead.
	_ = env
	real := repoRoot(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(real); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	code := run(nil, os.Stdout, os.Stderr, func(k string) string {
		if k == "GITHUB_OUTPUT" {
			return out
		}
		return ""
	})
	if code != 0 {
		t.Fatalf("run code %d", code)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "needs_approval=false") {
		t.Fatalf("output %q", got)
	}
}

func TestDocsAndTag(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("init")
	git("add", ".")
	git("commit", "-m", "base")
	baseCmd := exec.Command("git", "rev-parse", "HEAD")
	baseCmd.Dir = dir
	baseOut, err := baseCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimSpace(string(baseOut))
	if err := os.MkdirAll(filepath.Join(dir, "docs/research"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs/research/notes.md"), []byte("n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "bad research")
	if err := checkDocs(dir, "link", base); err == nil {
		t.Fatal("bad research name should fail")
	}
	if err := os.Remove(filepath.Join(dir, "docs/research/notes.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs/research/2027-01-01-notes.md"), []byte("n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "named research")
	if err := checkDocs(dir, "no link", base); err == nil {
		t.Fatal("unlinked research file should fail")
	}
	if err := checkDocs(dir, "see docs/research/2027-01-01-notes.md", base); err != nil {
		t.Fatal(err)
	}

	git("tag", "-a", "v1.2.3", "-m", "rel")
	if err := checkTag(dir, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	git("tag", "v1.2.4")
	if err := checkTag(dir, "v1.2.4"); err == nil {
		t.Fatal("lightweight tag should fail")
	}
	if err := checkTag(dir, "1.2.3"); err == nil {
		t.Fatal("unprefixed tag should fail")
	}
}

func TestLicenseSPDX(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "missing.go"), []byte("package missing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(dir); err == nil {
		t.Fatal("missing LICENSE should fail")
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(dir, "../.."))
}
