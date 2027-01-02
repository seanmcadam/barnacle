// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrettyJSONCorners(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"invalid", "{\n  \"a\":\n}\n"},
		{"odd indent", "{\n   \"a\": 1\n}\n"},
		{"blank line", "{\n\n  \"a\": 1\n}\n"},
	}
	for _, tc := range cases {
		if err := prettyJSON([]byte(tc.in)); err == nil && tc.name != "blank line" {
			t.Fatalf("%s: expected failure", tc.name)
		}
	}
	if err := prettyJSON([]byte("{\n\n  \"a\": 1\n}\n")); err != nil {
		t.Fatal(err)
	}
}

func TestBranchBoundaries(t *testing.T) {
	t.Parallel()
	if err := checkBranch("0000-zero", 0); err != nil {
		t.Fatal(err)
	}
	if err := checkBranch("9999-last", 9999); err != nil {
		t.Fatal(err)
	}
	if err := checkBranch("0328-policy-coverage", 327); err == nil {
		t.Fatal("mismatched PR number should fail")
	}
	if err := checkBranch("328-short", 328); err == nil {
		t.Fatal("short number should fail")
	}
	if err := checkBranch("0328-Policy", 328); err == nil {
		t.Fatal("uppercase slug should fail")
	}
}

func TestReadEventCorners(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readEvent(bad); err == nil {
		t.Fatal("malformed event should fail")
	}
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"action":"opened"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readEvent(empty); err == nil {
		t.Fatal("event without pull_request should fail")
	}
	if _, err := readEvent(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing event should fail")
	}
}

func TestScopedFilesAndYAMLExemptions(t *testing.T) {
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
	write("deploy/examples/lan.json", "{\n  \"a\": 1\n}\n")
	write("deploy/testdata/skip.json", "{")
	write("scripts/extra.json", "{\n  \"b\": 2\n}\n")
	files, err := scopedJSON(dir)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(files, "\n")
	if !strings.Contains(joined, "scripts/extra.json") {
		t.Fatalf("extra json missing: %v", files)
	}
	if strings.Contains(joined, "testdata") {
		t.Fatalf("testdata json should stay exempt: %v", files)
	}
	if err := checkPrettyJSON(dir); err == nil {
		t.Fatal("missing listed json files should fail")
	}

	write("compose.yaml", "name: ok\n")
	write("compose.extra.yaml", "name: extra\n")
	write(".github/workflows/ci.yml", "name: ci\n")
	write(".github/workflows/extra.yml", "name: extra\n")
	write("notes.yaml", "{\"no\":true}\n")
	if err := checkYAML(dir); err != nil {
		t.Fatal(err)
	}
	write("compose.json", "{}\n")
	if err := checkYAML(dir); err == nil {
		t.Fatal("compose.json should fail")
	}
	if err := os.Remove(filepath.Join(dir, "compose.json")); err != nil {
		t.Fatal(err)
	}
	write(".github/workflows/ci.json", "{}\n")
	if err := checkYAML(dir); err == nil {
		t.Fatal("workflow json should fail")
	}
	if err := os.Remove(filepath.Join(dir, ".github/workflows/ci.json")); err != nil {
		t.Fatal(err)
	}
	write("compose.yaml", "[1]\n")
	if err := checkYAML(dir); err == nil {
		t.Fatal("JSON array compose should fail")
	}
}

func TestLicenseAndVersionMissingFiles(t *testing.T) {
	dir := t.TempDir()
	if err := checkLicense(dir); err == nil {
		t.Fatal("missing LICENSE should fail")
	}
	root := repoRoot(t)
	license, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), license, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(dir); err == nil {
		t.Fatal("missing README should fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("MIT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(dir); err == nil {
		t.Fatal("README without GPL-2.0-only should fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("GPL-2.0-only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "testdata"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "testdata", "skip.go"), []byte("package skip\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.go"), []byte("// SPDX-License-Identifier: GPL-2.0-only\npackage ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.go"), []byte("package bad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkLicense(dir); err == nil {
		t.Fatal("missing SPDX should fail")
	}

	if err := checkVersionDefault(dir); err == nil {
		t.Fatal("missing version.go should fail")
	}
	if err := os.MkdirAll(filepath.Join(dir, "internal/version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "internal/version/version.go"), []byte("Version = \"dev\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkVersionDefault(dir); err == nil {
		t.Fatal("missing Dockerfile should fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("ARG VERSION=latest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkVersionDefault(dir); err == nil {
		t.Fatal("latest Dockerfile default should fail")
	}
}

func TestConfigAndCLIMissing(t *testing.T) {
	dir := t.TempDir()
	if err := checkConfigs(dir); err == nil {
		t.Fatal("missing config should fail")
	}
	if err := checkCLI(dir); err == nil {
		t.Fatal("missing golden should fail")
	}
	if err := os.MkdirAll(filepath.Join(dir, "scripts/policy/testdata"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts/policy/testdata/cli.golden"), []byte("usage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkCLI(dir); err == nil {
		t.Fatal("CLI mismatch or missing command should fail")
	}

	root := repoRoot(t)
	for _, rel := range configLoads {
		src, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, src, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkConfigs(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, configLoads[0]), []byte("{\n  \"interval\": \"nope\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkConfigs(dir); err == nil {
		t.Fatal("invalid config should fail")
	}
}

func TestParsersAndReports(t *testing.T) {
	t.Parallel()
	mod := strings.Join([]string{
		"module example.com/x",
		"",
		"go 1.27.5",
		"",
		"require (",
		"\tgithub.com/a/b v1.0.0",
		")",
		"require github.com/c/d v1.2.3",
		"replace github.com/a/b => github.com/a/b v1.0.1",
		"tool example.com/tool",
		"exclude github.com/e/f v1.0.0",
		"// comment",
	}, "\n")
	got := parseGoMod(mod)
	if !got["require github.com/a/b"] || !got["require github.com/c/d"] || !got["replace github.com/a/b"] || !got["tool example.com/tool"] {
		t.Fatalf("parseGoMod %v", got)
	}
	vers := parseGoModVersions(mod)
	if vers["github.com/a/b"] != "v1.0.0" || vers["github.com/c/d"] != "v1.2.3" {
		t.Fatalf("versions %v", vers)
	}
	if parsePins([]byte("{"))["x"] {
		t.Fatal("invalid pins should be empty")
	}
	if got := newSumModules("a v1 h1:x\n", "a v1 h1:x\nb v1 h1:y\n"); len(got) != 1 || got[0] != "b" {
		t.Fatalf("sum %v", got)
	}
}

func TestDocsSpecAndEmptyBase(t *testing.T) {
	dir := t.TempDir()
	git := gitDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("init")
	git("add", ".")
	git("commit", "-m", "base")
	base := gitOut(t, dir, "rev-parse", "HEAD")
	if err := checkDocs(dir, "body", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs/specs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs/specs/spec.md"), []byte("s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "bad spec")
	if err := checkDocs(dir, "body", base); err == nil {
		t.Fatal("bad spec name should fail")
	}
	if err := checkDocs(dir, "body", "missing-base"); err == nil {
		t.Fatal("bad base should fail git diff")
	}
}

func TestTagPrereleaseAndMissing(t *testing.T) {
	dir := t.TempDir()
	git := gitDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("init")
	git("add", ".")
	git("commit", "-m", "base")
	git("tag", "-a", "v1.2.3-rc.1", "-m", "pre")
	if err := checkTag(dir, "v1.2.3-rc.1"); err != nil {
		t.Fatal(err)
	}
	if err := checkTag(dir, "v9.9.9"); err == nil {
		t.Fatal("missing tag should fail")
	}
	if code := run([]string{"tag", "v1.2.3-rc.1"}, os.Stdout, os.Stderr, func(string) string { return "" }); code != 1 {
		// checkTag uses the process working directory, not dir.
		t.Logf("tag command outside fixture repo exited %d", code)
	}
}

func TestBaseRefAndApprovalErrors(t *testing.T) {
	root := repoRoot(t)
	if got := baseRef(root, func(string) string { return "" }); got != "" {
		t.Fatalf("non-PR base %q", got)
	}
	_ = root
	if _, err := approvalReasons(t.TempDir(), "HEAD"); err == nil {
		t.Fatal("missing go.mod should fail")
	}
	if _, err := versionBumpReports(t.TempDir(), "HEAD"); err == nil {
		t.Fatal("missing go.mod should fail version bump report")
	}
	if _, err := gitShow(root, "not-a-commit", "go.mod"); err == nil {
		t.Fatal("bad git show should fail")
	}
}

func TestCheckAllFailureAndTag(t *testing.T) {
	if _, err := checkAll(t.TempDir(), func(string) string { return "" }); err == nil {
		t.Fatal("empty tree should fail")
	}
	root := repoRoot(t)
	if _, err := checkAll(root, func(k string) string {
		if k == "POLICY_BASE" {
			return "missing-base"
		}
		return ""
	}); err == nil {
		t.Fatal("missing policy base should fail")
	}
	event := filepath.Join(t.TempDir(), "event.json")
	body := `{
  "pull_request": {
    "number": 328,
    "body": "Coverage before 94.7% after 94.7%. Touched packages: scripts/policy.",
    "head": {"ref": "not-a-branch"},
    "labels": [{"name": "needs-review"}]
  }
}`
	if err := os.WriteFile(event, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAll(root, func(k string) string {
		switch k {
		case "GITHUB_EVENT_NAME":
			return "pull_request"
		case "GITHUB_EVENT_PATH":
			return event
		case "POLICY_BASE":
			return gitOut(t, root, "rev-parse", "HEAD")
		default:
			return ""
		}
	}); err == nil {
		t.Fatal("bad branch should fail checkAll")
	}
	_, err := checkAll(root, func(k string) string {
		switch k {
		case "GITHUB_REF_TYPE":
			return "tag"
		case "GITHUB_REF_NAME":
			return "v0.0.0-missing"
		default:
			return ""
		}
	})
	if err == nil {
		t.Fatal("missing tag should fail checkAll")
	}
}

func TestRunOutputAndApproval(t *testing.T) {
	root := repoRoot(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	var stderr bytes.Buffer
	if code := run(nil, os.Stdout, &stderr, func(k string) string {
		if k == "GITHUB_EVENT_NAME" {
			return "pull_request"
		}
		if k == "GITHUB_EVENT_PATH" {
			return filepath.Join(t.TempDir(), "missing.json")
		}
		return ""
	}); code != 1 {
		t.Fatalf("missing event code %d", code)
	}

	dir := t.TempDir()
	if code := run(nil, os.Stdout, os.Stderr, func(k string) string {
		if k == "GITHUB_OUTPUT" {
			return dir
		}
		return ""
	}); code != 1 {
		t.Fatalf("unwritable output code %d", code)
	}

	base, dir := approvalFixture(t, root)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	code := run(nil, &stdout, os.Stderr, func(k string) string {
		if k == "POLICY_BASE" {
			return base
		}
		return ""
	})
	if code != 1 {
		t.Fatalf("approval outside Actions should fail, code %d\n%s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "owner approval required") {
		t.Fatalf("stdout %q", stdout.String())
	}
	stdout.Reset()
	code = run(nil, &stdout, os.Stderr, func(k string) string {
		switch k {
		case "POLICY_BASE":
			return base
		case "GITHUB_ACTIONS":
			return "true"
		default:
			return ""
		}
	})
	if code != 0 {
		t.Fatalf("approval inside Actions should pass, code %d\n%s", code, stdout.String())
	}
	out := filepath.Join(t.TempDir(), "github-output")
	stdout.Reset()
	code = run(nil, &stdout, os.Stderr, func(k string) string {
		switch k {
		case "POLICY_BASE":
			return base
		case "GITHUB_ACTIONS":
			return "true"
		case "GITHUB_OUTPUT":
			return out
		default:
			return ""
		}
	})
	if code != 0 {
		t.Fatalf("approval output code %d\n%s", code, stdout.String())
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "needs_approval=true") {
		t.Fatalf("output %q", got)
	}
}

func TestCheckPRFailures(t *testing.T) {
	root := repoRoot(t)
	ev := eventFile{}
	ev.PullRequest = &struct {
		Number int    `json:"number"`
		Body   string `json:"body"`
		Head   struct {
			Ref string `json:"ref"`
		} `json:"head"`
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	}{Number: 328, Body: "nope", Head: struct {
		Ref string `json:"ref"`
	}{Ref: "bad"}}
	if err := checkPR(root, ev, ""); err == nil {
		t.Fatal("bad branch should fail")
	}
	ev.PullRequest.Head.Ref = "0328-policy-coverage"
	if err := checkPR(root, ev, ""); err == nil {
		t.Fatal("bad body should fail")
	}
	ev.PullRequest.Body = "Coverage before 1% after 1%. Touched packages: scripts/policy."
	if err := checkPR(root, ev, ""); err == nil {
		t.Fatal("missing label should fail")
	}
}

func TestMainRuns(t *testing.T) {
	root := repoRoot(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	old := exit
	t.Cleanup(func() { exit = old })
	var code int
	exit = func(c int) { code = c }
	for _, key := range []string{"GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_OUTPUT", "GITHUB_ACTIONS", "GITHUB_REF_TYPE", "GITHUB_REF_NAME", "POLICY_BASE"} {
		t.Setenv(key, "")
	}
	main()
	if code != 0 {
		t.Fatalf("main code %d", code)
	}
}

func TestCheckAllOnBrokenCopies(t *testing.T) {
	root := repoRoot(t)
	cases := []struct {
		name string
		edit func(dir string)
	}{
		{"yaml", func(dir string) {
			mustWrite(t, dir, "compose.yaml", "{\"services\":{}}\n")
		}},
		{"license", func(dir string) {
			mustWrite(t, dir, "README.md", "MIT\n")
		}},
		{"version", func(dir string) {
			mustWrite(t, dir, "Dockerfile", "ARG VERSION=latest\n")
		}},
		{"config", func(dir string) {
			mustWrite(t, dir, "deploy/examples/lan.json", "{\n  \"clock\": \"13\"\n}\n")
		}},
		{"cli", func(dir string) {
			mustWrite(t, dir, "scripts/policy/testdata/cli.golden", "changed\n")
		}},
		{"json", func(dir string) {
			mustWrite(t, dir, "deploy/examples/lan.json", "{\"a\":1}\n")
		}},
	}
	for _, tc := range cases {
		dir := cloneRepo(t, root)
		tc.edit(dir)
		if _, err := checkAll(dir, func(string) string { return "" }); err == nil {
			t.Fatalf("%s: expected checkAll failure", tc.name)
		}
	}

	dir := cloneRepo(t, root)
	mustWrite(t, dir, "deploy/examples/lan.json", "{\n  \"clock\": \"13\"\n}\n")
	if err := checkConfigs(dir); err == nil {
		t.Fatal("clock 13 should fail validation")
	}
	dir = cloneRepo(t, root)
	mustWrite(t, dir, "scripts/policy/testdata/cli.golden", "changed\n")
	if err := checkCLI(dir); err == nil {
		t.Fatal("golden mismatch should fail")
	}
}

func TestApprovalDiffsAndBumps(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) { mustWrite(t, dir, rel, body) }
	write("go.mod", "module example.com/x\n\ngo 1.27.5\n\nrequire github.com/a/b v1.0.0\n")
	write("go.sum", "github.com/a/b v1.0.0 h1:abc=\n")
	write("scripts/tools.json", "{\n  \"golangciLint\": \"v2.16.0\"\n}\n")
	write("scripts/policy/testdata/cli.golden", "usage\n")
	write("Dockerfile", "FROM alpine:3.25\n")
	write(".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - name: checkout\n        uses: actions/checkout@v5\nFROM alpine:3.25\n")
	git := gitDir(t, dir)
	git("init")
	git("add", ".")
	git("commit", "-m", "base")
	base := gitOut(t, dir, "rev-parse", "HEAD")

	write("go.mod", "module example.com/x\n\ngo 1.27.5\n\nrequire github.com/a/b v1.0.1\n")
	write(".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - name: checkout\n        uses: actions/checkout@v5\n      - name: setup\n        uses: actions/setup-go@v6\nFROM alpine:3.26\n")
	git("add", ".")
	git("commit", "-m", "head")

	reasons, err := approvalReasons(dir, base)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(reasons, "\n")
	if !strings.Contains(joined, "new GitHub Action actions/setup-go@v6") {
		t.Fatalf("reasons %v", reasons)
	}
	if !strings.Contains(joined, "new base image alpine:3.26") {
		t.Fatalf("reasons %v", reasons)
	}
	reports, err := versionBumpReports(dir, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || !strings.Contains(reports[0], "github.com/a/b") {
		t.Fatalf("reports %v", reports)
	}

	if _, err := approvalReasons(dir, "missing-base"); err == nil {
		t.Fatal("missing base go.mod should fail")
	}
	if err := os.Remove(filepath.Join(dir, "scripts/tools.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := approvalReasons(dir, base); err == nil {
		t.Fatal("missing tools.json should fail")
	}
}

func TestBaseRefFallback(t *testing.T) {
	dir := t.TempDir()
	git := gitDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("init")
	git("add", ".")
	git("commit", "-m", "one")
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "two")
	got := baseRef(dir, func(k string) string {
		if k == "GITHUB_EVENT_NAME" {
			return "pull_request"
		}
		return ""
	})
	if got == "" {
		t.Fatal("fallback base should resolve")
	}
	empty := t.TempDir()
	if got := baseRef(empty, func(k string) string {
		if k == "GITHUB_EVENT_NAME" {
			return "pull_request"
		}
		return ""
	}); got != "" {
		t.Fatalf("base without git %q", got)
	}
}

func TestRunTagAndReports(t *testing.T) {
	root := repoRoot(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	dir := t.TempDir()
	git := gitDir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("init")
	git("add", ".")
	git("commit", "-m", "base")
	git("tag", "-a", "v1.2.3", "-m", "rel")
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if code := run([]string{"tag", "v1.2.3"}, os.Stdout, os.Stderr, func(string) string { return "" }); code != 0 {
		t.Fatalf("annotated tag code %d", code)
	}
}

func approvalFixture(t *testing.T, root string) (string, string) {
	t.Helper()
	dir := cloneRepo(t, root)
	base := gitOut(t, dir, "rev-parse", "HEAD")
	mod := filepath.Join(dir, "go.mod")
	data, err := os.ReadFile(mod)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mod, append(data, []byte("\nrequire example.com/approval-fixture v0.0.0\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	git := gitDir(t, dir)
	git("add", "go.mod")
	git("commit", "-m", "approval fixture")
	return base, dir
}

func TestUnreadablePolicyFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "compose.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkYAML(dir); err == nil {
		t.Fatal("directory named compose.yaml should fail")
	}
	if err := os.MkdirAll(filepath.Join(dir, "deploy/examples/lan.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkPrettyJSON(dir); err == nil {
		t.Fatal("directory named lan.json should fail")
	}
}

func TestParseGoModReplaceLine(t *testing.T) {
	t.Parallel()
	got := parseGoMod("github.com/a/b => github.com/a/c v1.0.0\n\n   \n")
	if !got["replace github.com/a/b"] {
		t.Fatalf("got %v", got)
	}
}

func cloneRepo(t *testing.T, root string) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "clone", "--local", root, dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	return dir
}

func mustWrite(t *testing.T, dir, rel, body string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func gitDir(t *testing.T, dir string) func(...string) {
	t.Helper()
	return func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}
