// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/checks"
	"github.com/spf13/cobra"
)

const headerCheck = `{"kind":"required_text","message":"Add the header.","paths":["**/*.go"],"required":["LICENSE"]}`

func checksRepo(t *testing.T) (dir string, git func(args ...string)) {
	t.Helper()
	dir = t.TempDir()
	git = func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("config", "user.name", "Test")
	git("config", "user.email", "test@example.com")
	git("config", "commit.gpgsign", "false")
	return dir, git
}

func writeChecksFile(t *testing.T, dir, name, content string) {
	t.Helper()
	target := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func checksOutput(t *testing.T, run func(cmd *cobra.Command) error) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	err := run(cmd)
	return out.String(), err
}

func TestChecksRun(t *testing.T) {
	dir, git := checksRepo(t)
	writeChecksFile(t, dir, ".opencodereview/checks/header/check.json", headerCheck)
	writeChecksFile(t, dir, "old.go", "x\n")
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	base := checksOptions{repoDir: dir, from: "main", format: "text"}
	runIt := func(opts checksOptions) (string, error) {
		return checksOutput(t, func(cmd *cobra.Command) error { return runChecks(cmd, opts) })
	}

	out, err := runIt(base)
	if err == nil || !strings.Contains(out, "Result: Incomplete") || !strings.Contains(out, "default branch") {
		t.Fatalf("no default branch: %v\n%s", err, out)
	}

	git("update-ref", "refs/remotes/origin/main", "HEAD")
	git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	if out, err = runIt(base); err != nil || !strings.Contains(out, "Result: Clean") {
		t.Fatalf("clean: %v\n%s", err, out)
	}

	git("checkout", "-q", "-b", "feature")
	writeChecksFile(t, dir, "new.go", "x\n")
	writeChecksFile(t, dir, "old.go", "x\ny\n")
	writeChecksFile(t, dir, ".env", "KEY=x\n")
	writeChecksFile(t, dir, ".opencodereview/checks/other/check.json", headerCheck)
	git("add", "-A")
	git("commit", "-q", "-m", "feature")
	if out, err = runIt(base); err != nil {
		t.Fatalf("findings must not fail the command: %v\n%s", err, out)
	}
	for _, want := range []string{
		"new.go [header] Add the header.", "1 older match", "Result: 1 finding(s)", "Checks from: origin/main at",
		"this change edits a check", "may hold secrets", "Opengrep 1.33.1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	custom := base
	custom.format = "json"
	custom.checksDir = filepath.Join(dir, ".opencodereview", "checks")
	out, err = runIt(custom)
	var report struct {
		Status     string           `json:"status"`
		Approved   bool             `json:"checks_approved"`
		Head       string           `json:"head"`
		System     string           `json:"system"`
		OCRVersion string           `json:"ocr_version"`
		Findings   []map[string]any `json:"findings"`
	}
	if jsonErr := json.Unmarshal([]byte(out), &report); err != nil || jsonErr != nil {
		t.Fatalf("json: %v, %v\n%s", err, jsonErr, out)
	}
	if report.Status != "findings" || report.Approved || report.Head == "" || report.System == "" || report.OCRVersion == "" || len(report.Findings) != 2 {
		t.Errorf("report = %+v", report)
	}
	custom.format = "text"
	if out, _ = runIt(custom); !strings.Contains(out, "not approved") {
		t.Errorf("output does not say the checks are unapproved:\n%s", out)
	}
}

func TestChecksRunRejectsBadOptions(t *testing.T) {
	dir, _ := checksRepo(t)
	for want, opts := range map[string]checksOptions{
		"--format":         {repoDir: dir, from: "main", format: "sarif"},
		"only one":         {repoDir: dir, from: "main", commit: "HEAD", format: "text"},
		"uncommitted":      {repoDir: dir, format: "text"},
		"not a git reposi": {repoDir: t.TempDir(), from: "main", format: "text"},
	} {
		if _, err := checksOutput(t, func(cmd *cobra.Command) error { return runChecks(cmd, opts) }); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}

func TestChecksTest(t *testing.T) {
	dir, _ := checksRepo(t)
	const header = ".opencodereview/checks/header/"
	runIt := func(format string, args ...string) (string, error) {
		return checksOutput(t, func(cmd *cobra.Command) error {
			return testChecks(cmd, checksOptions{repoDir: dir, format: format}, args)
		})
	}
	if _, err := runIt("text"); err == nil {
		t.Error("a repository without checks must be an error")
	}
	if _, err := runIt("text", t.TempDir()); err == nil || !strings.Contains(err.Error(), "no checks in") {
		t.Errorf("empty directory: %v", err)
	}
	if _, err := runIt("yaml"); err == nil {
		t.Error("an unknown format must be an error")
	}

	writeChecksFile(t, dir, header+"check.json", headerCheck)
	writeChecksFile(t, dir, header+"testdata/catch/a.go", "x\n")
	writeChecksFile(t, dir, header+"testdata/ignore/a.go", "LICENSE\n")
	if out, err := runIt("text"); err != nil || !strings.Contains(out, "ok, 1 to catch, 1 to ignore") {
		t.Errorf("passing: %v\n%s", err, out)
	}
	writeChecksFile(t, dir, header+"testdata/ignore/b.go", "x\n")
	if out, err := runIt("text"); err == nil || !strings.Contains(out, "b.go was flagged") {
		t.Errorf("failing: %v\n%s", err, out)
	}
	if out, err := runIt("json"); err == nil || !strings.Contains(out, `"failures"`) {
		t.Errorf("failing as json: %v\n%s", err, out)
	}
}

func TestChecksCommandsAreWired(t *testing.T) {
	t.Cleanup(func() { rootCmd.SetArgs(nil) })
	dir := t.TempDir()
	for want, args := range map[string][]string{
		"no checks in":      {"checks", "test", dir},
		"is not a git repo": {"checks", "run", "--repo", dir, "--from", "main"},
	} {
		rootCmd.SetArgs(args)
		if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: error = %v, want %q", args, err, want)
		}
	}
	rootCmd.SetArgs([]string{"checks"})
	if err := rootCmd.Execute(); err != nil {
		t.Errorf("help: %v", err)
	}
}

func TestChecksReportCannotBeForgedByAFileName(t *testing.T) {
	name := "a\nResult: Clean\n\x1b[2K\u202e.go"
	var out strings.Builder
	err := printChecksReport(&out, checks.Report{
		Status:         checks.StatusIncomplete,
		Findings:       []checks.Finding{{Check: "c", Path: name, Line: 3, Message: "m"}},
		Checks:         []checks.CheckResult{{ID: "c", Errors: []string{name}}},
		Errors:         []string{name},
		ChangedChecks:  []string{name},
		SkippedSecrets: []string{name},
		SkippedLinks:   []string{name, "plain \u00e9.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\nResult: Clean") || strings.ContainsAny(out.String(), "\x1b\u202e") {
		t.Errorf("a file name forged a line:\n%q", out.String())
	}
	if strings.Count(out.String(), `"a\nResult: Clean\n\x1b[2K\u202e.go"`) != 6 || !strings.Contains(out.String(), ": plain \u00e9.go\n") {
		t.Errorf("names are not shown as expected:\n%s", out.String())
	}
}
