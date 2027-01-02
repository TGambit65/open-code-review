// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
	ai.hardFail["a.go"], ai.hardFail["b.go"] = true, true
	startFakeLLM(t, ai)
	t.Setenv(testAsProgramEnv, "1")
	t.Setenv("OCR_HOME", t.TempDir())
	questions := examQuestionFolder(t)

	stdout, stderr, err := examCommand(t, "run", "--questions", questions, "--", "--effort", "low")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.HasPrefix(stdout, "UNFINISHED: 0 of 3") || !strings.Contains(stderr, "2 reviews in a row didn't finish") || !strings.Contains(stderr, "HTTP 402") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if got := ai.attemptCounts()["c.go"]; got != 0 {
		t.Errorf("the third question was reviewed after two failures: %d requests", got)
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
		len(report.Models) != 1 || report.Models[0] != "claude-test" || report.Setup.ReviewerDigest == "" {
		t.Errorf("report = %+v", report)
	}
	if strings.Contains(stderr, "stopped early") {
		t.Errorf("a finished exam says it stopped: %s", stderr)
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
		for _, name := range []string{"q01", "q02", "q03"} {
			answer := `{"comments": []}`
			if out == after && name == "q01" {
				answer = `{"comments": [{"path": "a.go", "start_line": 5, "end_line": 5, "content": "Divides by zero"}]}`
			}
			if err := os.WriteFile(filepath.Join(out, "answers", name+".json"), []byte(answer), 0o644); err != nil {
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
