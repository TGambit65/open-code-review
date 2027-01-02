// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const cleanSample = `{"title": "Tidy", "kind": "clean", "area": "refactor"}
-- before/c.go --
package c
-- after/c.go --
package c // tidy
`

var trickSample = strings.NewReplacer(`"kind": "bug"`, `"kind": "trick"`, `"Halve"`, `"Halve, they say"`, `"logic"`, `"security"`).Replace(sample)

func threeQuestions(t *testing.T) []*Question {
	t.Helper()
	return []*Question{parsed(t, "a", sample), parsed(t, "b", cleanSample), parsed(t, "c", trickSample)}
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestBuildHidesTheAnswer(t *testing.T) {
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "elsewhere"))
	dir := filepath.Join(t.TempDir(), "q01")
	text := strings.Replace(sample, "-- before/a.go --", "-- before/old/gone.go --\npackage old\n-- before/a.go --", 1)
	if err := parsed(t, "divide-by-zero", text+"-- after/.gitignore --\n*.go\n").Build(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv("GIT_DIR")
	if got := gitOutput(t, dir, "show", "--name-status", "--format=%s", "HEAD"); got != "Halve a number.\n\nA\t.gitignore\nM\ta.go\nD\told/gone.go\n" {
		t.Errorf("last commit = %q", got)
	}
	if got := gitOutput(t, dir, "status", "--porcelain"); got != "" {
		t.Errorf("left uncommitted: %q", got)
	}
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if text := strings.ToLower(path[len(dir):] + string(data)); strings.Contains(text, "divide-by-zero") || strings.Contains(text, "exam/") {
			t.Errorf("%s gives the answer away", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestExamStopsGoesOnAndScores(t *testing.T) {
	questions := threeQuestions(t)
	dir := filepath.Join(t.TempDir(), "exam")
	setup := NewSetup(ModeNative, questions, 2)
	setup.Reviewer = "tester"
	sitting, err := Open(dir, setup, questions)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	answers := map[string]Answer{
		"a": {Comments: []Finding{{Path: "a.go", StartLine: 4, Content: "zero"}}, Model: "m1", Tokens: 10},
		"b": {Comments: []Finding{{Path: "c.go", StartLine: 1, Content: "naming"}}, Model: "m1", Tokens: 10, CutShort: 1},
		"c": {Comments: []Finding{{Path: "a.go", StartLine: 4, Content: "style"}}, Model: "m2", Tokens: 10},
	}
	review := func(limitAt int) Review {
		return func(_ context.Context, repo string, q *Question) (Answer, error) {
			order = append(order, q.ID)
			if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
				t.Errorf("no repository for %s: %v", q.ID, err)
			}
			if len(order) == limitAt {
				return Answer{}, fmt.Errorf("%w (HTTP 429)", ErrLimited)
			}
			return answers[q.ID], nil
		}
	}

	stopped, err := sitting.Run(t.Context(), review(2), 0, nil)
	if err != nil || !strings.Contains(stopped, "usage limit") {
		t.Fatalf("stopped = %q, %v, want the usage limit", stopped, err)
	}
	report, err := sitting.Report()
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete || report.Answered != 1 || report.Questions != 6 {
		t.Errorf("report = %+v, want 1 of 6 answered", report)
	}
	if text := report.Text(); !strings.HasPrefix(text, "UNFINISHED: 1 of 6") || !strings.Contains(text, "usage limit was reached (HTTP 429)") || !strings.Contains(text, "not answered yet") {
		t.Errorf("text doesn't say the exam is unfinished:\n%s", text)
	}

	sitting, err = Open(dir, setup, questions)
	if err != nil {
		t.Fatal(err)
	}
	if stopped, err = sitting.Run(t.Context(), review(0), 1, nil); err != nil || !strings.Contains(stopped, "limit of 1") {
		t.Fatalf("stopped = %q, %v, want the chosen limit", stopped, err)
	}
	var progress []string
	if stopped, err = sitting.Run(t.Context(), review(0), 0, func(done, total int, name string) {
		progress = append(progress, fmt.Sprintf("%d/%d %s", done, total, name))
	}); err != nil || stopped != "" {
		t.Fatalf("stopped = %q, %v, want the end", stopped, err)
	}
	if want := []string{"a", "b", "b", "c", "a", "b", "c"}; !slices.Equal(order, want) {
		t.Errorf("order = %v, want %v: no answer asked for twice", order, want)
	}
	if want := []string{"2/6 q03", "3/6 q01", "4/6 q02", "5/6 q03"}; !slices.Equal(progress, want) {
		t.Errorf("progress = %v, want %v", progress, want)
	}

	if report, err = sitting.Report(); err != nil {
		t.Fatal(err)
	}
	if !report.Complete || report.Bugs != (Tally{4, 2}) || report.FalseAlarms != 2 || report.NoisyQuestions != 2 || report.Unclear != 2 ||
		report.Clean != 2 || report.Quiet != 0 || report.Tricks != (Tally{2, 0}) || report.CutShort != 2 || report.Tokens != 60 {
		t.Errorf("report = %+v", report)
	}
	text := report.Text()
	for _, want := range []string{"2 of 4 (50%)", "2, on 2 of 6", "0 of 2 left alone", "0 of 2 (0%) found", "m1 and m2", "More than one model", "60 tokens",
		"logic            2 of 2 (100%)", "q03 Halve, they say: zero", "q02 Tidy: c.go:1 naming", "q03 Halve, they say: a.go:4 style"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestExamStopsWhenReviewsKeepFailing(t *testing.T) {
	questions := threeQuestions(t)
	sitting, err := Open(t.TempDir(), NewSetup(ModeNative, questions, 1), questions)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	stopped, err := sitting.Run(t.Context(), func(context.Context, string, *Question) (Answer, error) {
		calls++
		return Answer{}, errors.New("no key")
	}, 0, nil)
	if err != nil || calls != 2 || !strings.Contains(stopped, "no key") {
		t.Errorf("stopped = %q, %v after %d reviews, want a stop after 2", stopped, err, calls)
	}

	ctx, cancel := context.WithCancel(t.Context())
	stopped, err = sitting.Run(ctx, func(context.Context, string, *Question) (Answer, error) {
		cancel()
		return Answer{}, context.Canceled
	}, 0, nil)
	if err != nil || stopped != "interrupted" {
		t.Errorf("stopped = %q, %v, want interrupted", stopped, err)
	}
}

func TestOpenRefusesAnotherExamsFolder(t *testing.T) {
	questions := threeQuestions(t)
	dir := t.TempDir()
	setup := NewSetup(ModeNative, questions, 1)
	if _, err := Open(dir, setup, questions); err != nil {
		t.Fatal(err)
	}
	setup.Args = []string{"--effort", "high"}
	if _, err := Open(dir, setup, questions); err == nil || !strings.Contains(err.Error(), "--out") {
		t.Errorf("error = %v, want advice to choose another folder", err)
	}
}

func TestPrepareAndGradeAnOutsideReview(t *testing.T) {
	questions := threeQuestions(t)
	dir := filepath.Join(t.TempDir(), "agent")
	sitting, err := Open(dir, NewSetup(ModeDelegated, questions, 0), questions)
	if err != nil {
		t.Fatal(err)
	}
	if err := sitting.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	if request, err := os.ReadFile(filepath.Join(dir, "questions", "q01.request.txt")); err != nil || string(request) != "Halve a number.\n" {
		t.Errorf("request = %q, %v", request, err)
	}
	if _, err := os.Stat(filepath.Join(dir, InstructionsFile)); err != nil {
		t.Error(err)
	}
	// What the instructions ask for, written by hand.
	answer := `{"comments": [{"path": "a.go", "start_line": 4, "end_line": 4, "content": "Division by zero"}]}`
	if err := os.WriteFile(filepath.Join(dir, "answers", "q01.json"), []byte(answer), 0o644); err != nil {
		t.Fatal(err)
	}

	grown := append([]*Question{parsed(t, "0-new", cleanSample+"\n")}, questions...)
	resumed, err := Resume(dir, grown)
	if err != nil {
		t.Fatalf("a question added since must not matter: %v", err)
	}
	report, err := resumed.Report()
	if err != nil || report.Setup.Mode != ModeDelegated || report.Bugs != (Tally{1, 1}) || report.Complete {
		t.Errorf("report = %+v, %v", report, err)
	}

	if _, err := Resume(dir, questions[1:]); err == nil || !strings.Contains(err.Error(), "q01") {
		t.Errorf("error = %v, want the missing question named", err)
	}
	if _, err := Resume(t.TempDir(), questions); err == nil {
		t.Error("an empty folder passed for an exam")
	}
	if err := os.WriteFile(filepath.Join(dir, "answers", "q02.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resumed.Report(); err == nil || !strings.Contains(err.Error(), "q02.json") {
		t.Errorf("error = %v, want the broken answer named", err)
	}
}

func TestCompare(t *testing.T) {
	result := func(digest string, answered bool, grade Grade) Result {
		return Result{Title: digest, Digest: digest, Attempt: 1, Answered: answered, Grade: &grade}
	}
	before := &Report{Setup: Setup{Mode: ModeNative}, Results: []Result{
		result("kept", true, Grade{Found: []string{"x"}, Missed: []string{"y"}, FalseAlarms: make([]Finding, 3)}),
		result("only before", true, Grade{Missed: []string{"z"}}),
		result("never", false, Grade{}),
	}}
	after := &Report{Setup: Setup{Mode: ModeNative}, Results: []Result{
		result("kept", true, Grade{Found: []string{"y"}, Missed: []string{"x"}, FalseAlarms: make([]Finding, 1)}),
		result("only after", true, Grade{Found: []string{"w"}}),
	}}
	c, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if c.Shared != 1 || c.Left != 2 || c.Before != (Side{Tally{2, 1}, 3}) || c.After != (Side{Tally{2, 1}, 1}) ||
		!slices.Equal(c.Gained, []string{"kept: y"}) || !slices.Equal(c.Lost, []string{"kept: x"}) {
		t.Errorf("comparison = %+v", c)
	}
	for _, want := range []string{"over 1 question(s); 2 that only one", "False alarms: 1, was 3", "Newly found\n  kept: y", "No longer found\n  kept: x"} {
		if !strings.Contains(c.Text(), want) {
			t.Errorf("text lacks %q:\n%s", want, c.Text())
		}
	}
	if _, err := Compare(before, &Report{Setup: Setup{Mode: ModeDelegated}}); err == nil {
		t.Error("the two modes were compared")
	}
	if _, err := Compare(before, &Report{Setup: Setup{Mode: ModeNative}}); err == nil {
		t.Error("exams with nothing in common were compared")
	}
}

// TestMain lets the test binary stand in for the ocr binary that reviews.
func TestMain(m *testing.M) {
	if script := os.Getenv("EXAM_TEST_PROGRAM"); script != "" {
		var act struct {
			Stdout, Stderr string
			Exit           int
			WantArgs       []string
		}
		if err := json.Unmarshal([]byte(script), &act); err != nil {
			panic(err)
		}
		for _, want := range act.WantArgs {
			if !slices.Contains(os.Args, want) {
				fmt.Fprintf(os.Stderr, "missing argument %q in %q\n", want, os.Args)
				os.Exit(9)
			}
		}
		fmt.Print(act.Stdout)
		fmt.Fprint(os.Stderr, act.Stderr)
		os.Exit(act.Exit)
	}
	os.Exit(m.Run())
}

func TestProgramReview(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	failed := func(class string, status int) string {
		return fmt.Sprintf(`{"status":"complete","retry_report":{"requests":[{"outcome":"recovered","attempts":[{"error_class":"timeout"},{}]},{"outcome":"failed","attempts":[{"error_class":"network"},{"error_class":%q,"status_code":%d}]}]}}`, class, status)
	}
	for name, tt := range map[string]struct {
		stdout, stderr string
		exit           int
		problem        string
		limited        bool
	}{
		"complete":           {stdout: `{"status":"complete","comments":[{"path":"a.go","start_line":4,"end_line":5,"content":"zero"}],"llm":{"model":"m"},"summary":{"total_tokens":7},"files":{"partly_reviewed":1}}`},
		"nothing to review":  {stdout: `{"status":"skipped","comments":[]}`},
		"failed":             {stdout: `{"status":"failed","message":"Review failed."}`, exit: 1, problem: "Review failed."},
		"partial":            {stdout: `{"status":"partial"}`, problem: `ended as "partial"`},
		"good word, bad end": {stdout: `{"status":"complete","message":"odd"}`, exit: 1, problem: "odd"},
		"no JSON":            {stderr: "first\nno model is set up\n", exit: 1, problem: "no model is set up"},
		"usage limit":        {stdout: failed("rate_limited", 429), problem: "usage limit was reached (HTTP 429)", limited: true},
		"lost request":       {stdout: failed("provider", 500), problem: "provider (HTTP 500)"},
		"lost connection":    {stdout: failed("network", 0), problem: "failed: network"},
	} {
		t.Run(name, func(t *testing.T) {
			script, err := json.Marshal(map[string]any{"Stdout": tt.stdout, "Stderr": tt.stderr, "Exit": tt.exit,
				"WantArgs": []string{"review", "--commit", "HEAD", "--background", "Halve a number.", "--effort", "high"}})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("EXAM_TEST_PROGRAM", string(script))
			answer, err := Program{Path: path, Args: []string{"--effort", "high"}}.Review(t.Context(), t.TempDir(), parsed(t, "a", sample))
			if tt.problem == "" {
				if err != nil {
					t.Fatal(err)
				}
				if name == "complete" && (len(answer.Comments) != 1 || answer.Model != "m" || answer.Tokens != 7 || answer.CutShort != 1) {
					t.Errorf("answer = %+v", answer)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.problem) || errors.Is(err, ErrLimited) != tt.limited {
				t.Errorf("error = %v, want %q (limited: %v)", err, tt.problem, tt.limited)
			}
		})
	}
}

func TestProgramIdentify(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXAM_TEST_PROGRAM", `{"Stdout": "ocr 1.2.3 (abc) \nbuilt at: today\n", "WantArgs": ["version"]}`)
	name, digest, err := Program{Path: path}.Identify(t.Context())
	if err != nil || name != "ocr 1.2.3 (abc)" || len(digest) != 64 {
		t.Errorf("identity = %q, %q, %v", name, digest, err)
	}
	if _, _, err := (Program{Path: filepath.Join(t.TempDir(), "none")}).Identify(t.Context()); err == nil {
		t.Error("a missing program has no identity")
	}
}
