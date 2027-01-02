// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/exam"
)

// examQuestionFolder writes three questions whose files the stand-in AI can
// tell apart.
func examQuestionFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for file, marker := range map[string]string{"a.go": "MARKER_ALPHA", "b.go": "MARKER_BETA", "c.go": "MARKER_GAMMA"} {
		text := `{"title": "Halve ` + file + `", "kind": "bug", "area": "logic",
 "bugs": [{"id": "zero", "at": [{"file": "` + file + `", "text": "return n / d"}], "words": ["zero"]}]}
-- before/` + file + ` --
package a
-- after/` + file + ` --
package a

// ` + marker + `
func half(n, d int) int {
	return n / d
}
`
		if err := os.WriteFile(filepath.Join(dir, file+".txtar"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// examCommand runs an exam command the way the program would.
func examCommand(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	saved, savedPrepare := examOpts, examPrepareOpts
	t.Cleanup(func() { examOpts, examPrepareOpts = saved, savedPrepare })
	examOpts, examPrepareOpts = examOptions{format: "text", repeat: 1}, examOptions{reviewer: "agent"}
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(append([]string{"exam"}, args...))
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil); rootCmd.SetArgs(nil) })
	// A command keeps the first context it is given, so it must outlive this test.
	err = rootCmd.ExecuteContext(context.Background())
	return out.String(), errOut.String(), err
}

func TestExamRunStopsGoesOnAndReports(t *testing.T) {
	ai := newFakeLLM()
	ai.hardFail["a.go"], ai.hardFail["b.go"], ai.hardFail["c.go"] = true, true, true
	startFakeLLM(t, ai)
	t.Setenv(testAsProgramEnv, "1")
	t.Setenv("OCR_HOME", t.TempDir())
	questions := examQuestionFolder(t)

	stdout, stderr, err := examCommand(t, "run", "--questions", questions, "--", "--effort", "low")
	if !errors.Is(err, errExamUnfinished) {
		t.Fatalf("error = %v, want the exam called unfinished\n%s", err, stderr)
	}
	if !strings.HasPrefix(stdout, "UNFINISHED: 0 of 3") || !strings.Contains(stderr, "2 reviews in a row didn't finish") || !strings.Contains(stderr, "HTTP 402") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	counts := ai.attemptCounts()
	if reviewed := len(slices.DeleteFunc([]string{"a.go", "b.go", "c.go"}, func(file string) bool { return counts[file] == 0 })); reviewed != 2 {
		t.Errorf("requests = %v, want none for a third question after two failures", counts)
	}

	ai.mu.Lock()
	clear(ai.hardFail)
	ai.mu.Unlock()
	stdout, stderr, err = examCommand(t, "run", "--questions", questions, "--format", "json", "--", "--effort", "low")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var report exam.Report
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	if !report.Complete || report.Questions != 3 || report.Bugs != (exam.Tally{Planted: 3}) || report.Tokens == 0 ||
		len(report.Models) != 1 || report.Models[0] != "claude-test" || report.Setup.ReviewerDigest == "" ||
		report.Setup.Settings["model"] != "claude-test" || report.Setup.Settings["effort"] != "low" || report.NotRead != 0 || report.NoFileRecord {
		t.Errorf("report = %+v", report)
	}
	if strings.Contains(stderr, "stopped early") {
		t.Errorf("a finished exam says it stopped: %s", stderr)
	}
}

func TestExamRunGoesOnOnlyWithTheSameSettings(t *testing.T) {
	ai := newFakeLLM()
	startFakeLLM(t, ai)
	t.Setenv(testAsProgramEnv, "1")
	home, out := t.TempDir(), t.TempDir()
	t.Setenv("OCR_HOME", home)
	questions := examQuestionFolder(t)
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(home, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) error {
		_, _, err := examCommand(t, append([]string{"run", "--questions", questions, "--out", out, "--limit", "1"}, args...)...)
		return err
	}
	if err := run(); !errors.Is(err, errExamUnfinished) {
		t.Fatal(err)
	}
	for name, change := range map[string]struct {
		file, text, want string
	}{
		"effort":   {"config.json", `{"effort": "high"}`, "(effort)"},
		"tokens":   {"config.json", `{"max_tokens": 5000}`, "(other AI settings)"},
		"rules":    {"rule.json", `{"rules": [{"path": "**/*.go", "rule": "Look for typos."}]}`, "(rules)"},
		"language": {"config.json", `{"language": "Chinese"}`, "English words"},
		"broken":   {"config.json", `{`, "config"},
	} {
		write(change.file, change.text)
		if err := run(); err == nil || !strings.Contains(err.Error(), change.want) {
			t.Errorf("%s: error = %v, want one about %q", name, err, change.want)
		}
		if err := os.Remove(filepath.Join(home, change.file)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OCR_LLM_MODEL", "another")
	if err := run(); err == nil || !strings.Contains(err.Error(), "(model)") {
		t.Errorf("error = %v, want the changed model named", err)
	}
	t.Setenv("OCR_LLM_MODEL", "claude-test")
	write("config.json", `{"language": "en-GB", "mcp_servers": {}}`)
	if err := run("--", "--a-flag-of-another-build"); err == nil || !strings.Contains(err.Error(), "options") {
		t.Errorf("error = %v, want the other options named", err)
	}
}

func TestExamTakesRelativePaths(t *testing.T) {
	ai := newFakeLLM()
	startFakeLLM(t, ai)
	t.Setenv(testAsProgramEnv, "1")
	t.Setenv("OCR_HOME", t.TempDir())
	questions, out := examQuestionFolder(t), t.TempDir()
	t.Chdir(t.TempDir())
	if err := os.WriteFile("r.json", []byte(`{"rules": [{"path": "**/*.go", "rule": "Look for typos."}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := examCommand(t, "run", "--questions", questions, "--out", out, "--", "--rule", "r.json"); err != nil {
		t.Errorf("%v\n%s", err, stderr)
	}
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rule, notes := "--rule="+filepath.Join(here, "a.json"), "--background-file="+filepath.Join(here, "c.md")
	for _, tt := range []struct{ args, added []string }{
		{[]string{"--rule=a.json", "--model", "b", "--background-file", "c.md"}, []string{rule, notes}},
		{[]string{"-B", "c.md"}, []string{notes}},
		{[]string{"-Bc.md", "--new-flag", "x"}, []string{notes}},
		{[]string{"--rule", filepath.Join(here, "a.json")}, nil},
		{[]string{"--rule="}, nil},
	} {
		got, err := absolutePaths(tt.args, "rule", "background-file")
		if want := slices.Concat(tt.args, tt.added); err != nil || !slices.Equal(got, want) {
			t.Errorf("absolutePaths = %q, %v, want %q", got, err, want)
		}
	}
	if _, err := absolutePaths([]string{"--rule"}, "rule"); err == nil {
		t.Error("a flag without its value passed")
	}
}

func TestExamSettingsNameBadFlags(t *testing.T) {
	startFakeLLM(t, newFakeLLM())
	t.Setenv("OCR_HOME", t.TempDir())
	for want, args := range map[string][]string{
		"flags for the review": {"--timeout", "soon"},
		"effort":               {"--effort", "huge"},
		"rule file":            {"--rule", filepath.Join(t.TempDir(), "none.json")},
		"provider":             {"--provider", "nobody"},
	} {
		if _, err := examSettings(t.Context(), args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: error = %v, want one about %q", args, err, want)
		}
	}
	for language, want := range map[string]bool{"English": true, "en": true, "en-US": true, "British English": true, "Chinese": false, "Bengali": false} {
		if isEnglish(language) != want {
			t.Errorf("isEnglish(%q) = %v", language, !want)
		}
	}
}

func TestExamRunRefusesBadInput(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"format":          {[]string{"run", "--format", "xml"}, "xml"},
		"repeat":          {[]string{"run", "--repeat", "0"}, "--repeat"},
		"limit":           {[]string{"run", "--limit", "-1"}, "--limit"},
		"stray argument":  {[]string{"run", "high", "--", "--effort", "low"}, "after --"},
		"no questions":    {[]string{"run", "--questions", t.TempDir()}, "no *.txtar question files"},
		"no such ocr":     {[]string{"run", "--reviewer", filepath.Join(t.TempDir(), "none")}, "none"},
		"grade format":    {[]string{"grade", "x", "--format", "xml"}, "xml"},
		"grade questions": {[]string{"grade", "x", "--questions", t.TempDir()}, "no *.txtar question files"},
		"grade nothing":   {[]string{"grade", t.TempDir()}, "no exam in"},
		"compare format":  {[]string{"compare", "x", "y", "--format", "xml"}, "xml"},
		"compare nothing": {[]string{"compare", t.TempDir(), "y"}, "no exam in"},
		"decide nothing":  {[]string{"decide", t.TempDir(), "c01.1", "fair"}, "no exam in"},
		"check":           {[]string{"check", "--questions", t.TempDir()}, "no *.txtar question files"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := examCommand(t, tt.args...); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one about %q", err, tt.want)
			}
		})
	}
}

func TestExamWithAnOutsideReviewer(t *testing.T) {
	questions := examQuestionFolder(t)
	before, after := filepath.Join(t.TempDir(), "before"), filepath.Join(t.TempDir(), "after")
	for _, out := range []string{before, after} {
		stdout, _, err := examCommand(t, "prepare", "--questions", questions, "--out", out)
		if err != nil || !strings.Contains(stdout, "Wrote 3 question(s)") {
			t.Fatalf("%v\n%s", err, stdout)
		}
		if _, _, err := examCommand(t, "grade", out, "--questions", questions); !errors.Is(err, errExamUnfinished) {
			t.Errorf("grade without answers: error = %v", err)
		}
		for _, name := range []string{"c01", "c02", "c03"} {
			answer := `{"comments": []}`
			// The numbers don't follow the names, so look for the file.
			if _, err := os.Stat(filepath.Join(out, "work", "changes", name, "a.go")); err == nil && out == after {
				answer = `{"comments": [{"path": "a.go", "start_line": 5, "end_line": 5, "content": "Divides by zero"}]}`
			}
			if err := os.WriteFile(filepath.Join(out, "work", "results", name+".json"), []byte(answer), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if stdout, _, err := examCommand(t, "grade", after, "--questions", questions); err != nil || !strings.Contains(stdout, "1 of 3 (33%)") {
		t.Errorf("grade: %v\n%s", err, stdout)
	}
	if stdout, _, err := examCommand(t, "compare", before, after, "--questions", questions); err != nil || !strings.Contains(stdout, "Newly found\n  Halve a.go: zero") {
		t.Errorf("compare: %v\n%s", err, stdout)
	}
	stdout, _, err := examCommand(t, "compare", before, after, "--questions", questions, "--format", "json")
	var comparison exam.Comparison
	if err != nil || json.Unmarshal([]byte(stdout), &comparison) != nil || comparison.Shared != 3 {
		t.Errorf("compare: %v\n%s", err, stdout)
	}
	var finding string
	for _, name := range []string{"c01", "c02", "c03"} {
		if _, err := os.Stat(filepath.Join(after, "work", "changes", name, "a.go")); err == nil {
			finding = name + ".1"
		}
	}
	if stdout, _, err := examCommand(t, "decide", after, finding, "wrong", "--questions", questions); err != nil || stdout != "Saved. Bugs found: 0 of 3 (0%)\n" {
		t.Errorf("decide: %v\n%s", err, stdout)
	}
	if _, _, err := examCommand(t, "decide", after, finding, "nonsense", "--questions", questions); err == nil || !strings.Contains(err.Error(), "zero") {
		t.Errorf("decide: error = %v, want the choices", err)
	}
	if _, _, err := examCommand(t, "compare", before, before+"-none", "--questions", questions); err == nil {
		t.Error("a missing exam was compared")
	}
}

func TestExamCheckListsThePracticeQuestions(t *testing.T) {
	stdout, _, err := examCommand(t, "check")
	if err != nil || !strings.Contains(stdout, "planted bug(s)") {
		t.Errorf("%v\n%s", err, stdout)
	}
	if stdout, _, err = examCommand(t); err != nil || !strings.Contains(stdout, "ocr exam [command]") {
		t.Errorf("%v\n%s", err, stdout)
	}
}
