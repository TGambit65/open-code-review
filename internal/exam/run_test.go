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
	dir := filepath.Join(t.TempDir(), "c01")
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
				return Answer{Tokens: 5}, fmt.Errorf("%w (HTTP 429)", ErrLimited)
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
	if report.Complete || report.Answered != 1 || report.Questions != 6 || report.Tokens != 15 {
		t.Errorf("report = %+v, want 1 of 6 answered and the failed try's cost", report)
	}
	if text := report.Text(); !strings.HasPrefix(text, "UNFINISHED: 1 of 6") || !strings.Contains(text, "No answer\n  c02-1 Tidy: the AI service's usage limit was reached (HTTP 429)") || strings.Contains(text, "c03") {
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
	if want := []string{"a", "b", "c", "a", "b", "c", "b"}; !slices.Equal(order, want) {
		t.Errorf("order = %v, want %v: no answer asked for twice, and the one that failed last", order, want)
	}
	if want := []string{"2/6 c01", "3/6 c02", "4/6 c03", "5/6 c02"}; !slices.Equal(progress, want) {
		t.Errorf("progress = %v, want %v", progress, want)
	}

	if report, err = sitting.Report(); err != nil {
		t.Fatal(err)
	}
	if !report.Complete || report.Bugs != (Tally{4, 2, 2}) || report.FalseAlarms != 2 || report.NoisyQuestions != 2 || report.Unclear != 2 ||
		report.Clean != 2 || report.Quiet != 0 || report.Tricks != (Tally{2, 0, 2}) || report.CutShort != 2 || report.Tokens != 65 {
		t.Errorf("report = %+v", report)
	}
	text := report.Text()
	for _, want := range []string{"2 of 4 (50%) and up to 2 more to check by hand\n", "2, on 2 of 6", "0 of 2 left alone", "0 of 2 (0%) and up to 2 more", "m1 and m2", "More than one model", "65 tokens",
		"logic            2 of 2 (100%)", "c02-2.1 Tidy: c.go:1 naming", "To check by hand: is it about that bug?\n  c03-1.1 Halve, they say: zero: a.go:4 style",
		"Found, by these findings\n  c01-1.1 Halve: zero: a.go:4 zero", "Cut short\n  c02-1 Tidy: 1 file(s)", "ocr exam decide"} {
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

func TestQuestionsThatAlwaysFailDontBlockTheOthers(t *testing.T) {
	questions := append(threeQuestions(t), parsed(t, "d", cleanSample+"\n"))
	sitting, err := Open(t.TempDir(), NewSetup(ModeNative, questions, 1), questions)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(_ context.Context, _ string, q *Question) (Answer, error) {
		if q.ID == "a" || q.ID == "b" {
			return Answer{}, errors.New("content refused")
		}
		return Answer{}, nil
	}
	for range 2 {
		if stopped, err := sitting.Run(t.Context(), refused, 0, nil); err != nil || !strings.Contains(stopped, "content refused") {
			t.Fatalf("stopped = %q, %v", stopped, err)
		}
	}
	report, err := sitting.Report()
	if err != nil || report.Answered != 2 || report.Complete {
		t.Errorf("report = %+v, %v, want the two others answered", report, err)
	}
}

func TestTwoRunsOfOneExamAreKeptApart(t *testing.T) {
	questions := threeQuestions(t)
	dir := t.TempDir()
	sitting, err := Open(dir, NewSetup(ModeNative, questions, 1), questions)
	if err != nil {
		t.Fatal(err)
	}
	quiet := func(context.Context, string, *Question) (Answer, error) { return Answer{}, nil }
	_, err = sitting.Run(t.Context(), func(ctx context.Context, repo string, q *Question) (Answer, error) {
		if _, err := sitting.Run(ctx, quiet, 0, nil); err == nil || !strings.Contains(err.Error(), "another run") {
			t.Errorf("error = %v, want the second run turned away", err)
		}
		return quiet(ctx, repo, q)
	}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sitting.Run(t.Context(), quiet, 0, nil); err != nil {
		t.Errorf("the first run kept its lock: %v", err)
	}
}

func TestOpenRefusesAnotherExamsFolder(t *testing.T) {
	questions := threeQuestions(t)
	dir := t.TempDir()
	setup := func() Setup {
		s := NewSetup(ModeNative, questions, 1)
		s.Settings = map[string]string{"model": "m1", "effort": "low"}
		return s
	}
	if _, err := Open(dir, setup(), questions); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, setup(), questions); err != nil {
		t.Errorf("the same exam was refused: %v", err)
	}
	for want, change := range map[string]func(*Setup){
		"(options)":      func(s *Setup) { s.Args = []string{"--effort", "high"} },
		"(reviewer)":     func(s *Setup) { s.ReviewerDigest = "other" },
		"(repeat)":       func(s *Setup) { s.Repeat = 2 },
		"(questions)":    func(s *Setup) { delete(s.Questions, "c02") },
		"(kind of exam)": func(s *Setup) { s.Mode = ModeDelegated },
		"(model)":        func(s *Setup) { s.Settings["model"] = "m2" },
		"(effort, rules)": func(s *Setup) {
			s.Settings = map[string]string{"model": "m1", "rules": "r"}
		},
	} {
		changed := setup()
		change(&changed)
		if _, err := Open(dir, changed, questions); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--out") {
			t.Errorf("error = %v, want %q and advice to choose another folder", err, want)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, setupFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, setup(), questions); err == nil || !strings.Contains(err.Error(), setupFile) {
		t.Errorf("error = %v, want the broken file named", err)
	}
}

func TestAnswersThatCantBeGradedAreNotSilence(t *testing.T) {
	questions := threeQuestions(t)[:1]
	dir := t.TempDir()
	sitting, err := Open(dir, NewSetup(ModeDelegated, questions, 1), questions)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct{ answer, problem string }{
		"no problems found": {`{"comments": []}`, ""},
		"empty object":      {`{}`, `no "comments" list`},
		"null":              {`{"comments": null}`, `no "comments" list`},
		"another key":       {`{"findings": [{"path": "a.go", "content": "zero"}]}`, "findings"},
		"a key too many":    {`{"comments": [{"path": "a.go", "line": 4, "content": "zero"}]}`, "line"},
		"no path":           {`{"comments": [{"start_line": 4, "content": "zero"}]}`, `"path"`},
		"no content":        {`{"comments": [{"path": "a.go", "start_line": 4}]}`, `"content"`},
		"two objects":       {`{"comments": []} {"comments": []}`, "after the JSON"},
		"broken":            {`{`, "c01.json can't be graded"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, workDir, resultsDir, "c01.json"), []byte(tt.answer), 0o644); err != nil {
				t.Fatal(err)
			}
			report, err := sitting.Report()
			if err != nil {
				t.Fatal(err)
			}
			if got := report.Results[0].Problem; report.Complete != (tt.problem == "") || !strings.Contains(got, tt.problem) {
				t.Errorf("complete = %v, problem = %q, want %q", report.Complete, got, tt.problem)
			}
		})
	}
}

func TestReportSaysWhatWasNotRead(t *testing.T) {
	questions := threeQuestions(t)
	sitting, err := Open(t.TempDir(), NewSetup(ModeNative, questions, 1), questions)
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]Answer{
		"a": {NotRead: []string{"a.go"}},
		"b": {NotRead: []string{"c.go"}},
		"c": {Comments: []Finding{{Path: "a.go", StartLine: 4, Content: "zero"}}, NotRead: []string{"a.go"}, NoFileRecord: true},
	}
	if _, err := sitting.Run(t.Context(), func(_ context.Context, _ string, q *Question) (Answer, error) { return answers[q.ID], nil }, 0, nil); err != nil {
		t.Fatal(err)
	}
	report, err := sitting.Report()
	if err != nil || report.NotRead != 3 || report.Unseen != 1 || !report.NoFileRecord {
		t.Errorf("report = %+v, %v, want 3 files not read and 1 bug missed with them", report, err)
	}
	for _, want := range []string{"3 changed file(s) no AI looked at, with 1 of the missed bugs", "c01 Halve: zero (its file wasn't read)", "doesn't say which files"} {
		if !strings.Contains(report.Text(), want) {
			t.Errorf("text lacks %q:\n%s", want, report.Text())
		}
	}
}

func TestDecide(t *testing.T) {
	questions := threeQuestions(t)
	dir := t.TempDir()
	sitting, err := Open(dir, NewSetup(ModeNative, questions, 1), questions)
	if err != nil {
		t.Fatal(err)
	}
	comments := []Finding{{Path: "a.go", StartLine: 4, Content: "crashes on an empty list"}}
	review := func(_ context.Context, _ string, q *Question) (Answer, error) { return Answer{Comments: comments}, nil }
	if _, err := sitting.Run(t.Context(), review, 1, nil); err != nil {
		t.Fatal(err)
	}
	score := func() Tally {
		t.Helper()
		report, err := sitting.Report()
		if err != nil {
			t.Fatal(err)
		}
		return report.Bugs
	}
	for _, step := range []struct {
		finding, about, problem string
		want                    Tally
	}{
		{"c01.1", "", "choose one of fair, wrong, undo, zero", Tally{1, 0, 1}},
		{"c01.1", "zero", "", Tally{1, 1, 0}},
		{"c01.1", "wrong", "", Tally{1, 0, 0}},
		{"c01.1", "undo", "", Tally{1, 0, 1}},
		{"c01.2", "zero", "no finding c01.2", Tally{1, 0, 1}},
		{"c02.1", "fair", "no finding c02.1", Tally{1, 0, 1}},
		{"c01.1", "zero", "", Tally{1, 1, 0}},
	} {
		err := sitting.Decide(step.finding, step.about)
		if (err == nil) != (step.problem == "") || err != nil && !strings.Contains(err.Error(), step.problem) {
			t.Errorf("%s %s: error = %v, want %q", step.finding, step.about, err, step.problem)
		}
		if got := score(); got != step.want {
			t.Errorf("after %s %s: %+v, want %+v", step.finding, step.about, got, step.want)
		}
	}
	// A decision is about one text, not about whatever has its number later.
	comments[0].Content = "something else"
	if err := writeJSON(sitting.answerPath(sitting.sittings()[0]), Answer{Comments: comments}); err != nil {
		t.Fatal(err)
	}
	if got := score(); got != (Tally{1, 0, 1}) {
		t.Errorf("a changed finding kept its decision: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, decisionsFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := sitting.Report(); err == nil {
		t.Error("broken decisions were ignored")
	}
	if err := sitting.Decide("c01.1", "zero"); err == nil {
		t.Error("broken decisions were overwritten")
	}
}

func TestPrepareAndGradeAnOutsideReview(t *testing.T) {
	questions := threeQuestions(t)
	dir := filepath.Join(t.TempDir(), "agent")
	sitting, err := Open(dir, NewSetup(ModeDelegated, questions, 0), questions)
	if err != nil {
		t.Fatal(err)
	}
	work, err := sitting.Prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// The reviewer's folder holds its work and nothing that speaks of an exam.
	var names []string
	entries, err := os.ReadDir(work)
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if err != nil || filepath.Dir(work) != dir || !slices.Equal(names, []string{InstructionsFile, "changes", "results"}) {
		t.Errorf("%s holds %v, %v", work, names, err)
	}
	if text, err := os.ReadFile(filepath.Join(work, InstructionsFile)); err != nil || strings.Contains(strings.ToLower(string(text)), "exam ") || strings.Contains(string(text), "question") {
		t.Errorf("instructions = %s, %v", text, err)
	}
	if request, err := os.ReadFile(filepath.Join(work, "changes", "c01.request.txt")); err != nil || string(request) != "Halve a number.\n" {
		t.Errorf("request = %q, %v", request, err)
	}
	// What the instructions ask for, written by hand.
	answer := `{"comments": [{"path": "a.go", "start_line": 4, "end_line": 4, "content": "Division by zero"}]}`
	if err := os.WriteFile(filepath.Join(work, "results", "c01.json"), []byte(answer), 0o644); err != nil {
		t.Fatal(err)
	}

	grown := append([]*Question{parsed(t, "0-new", cleanSample+"\n")}, questions...)
	resumed, err := Resume(dir, grown)
	if err != nil {
		t.Fatalf("a question added since must not matter: %v", err)
	}
	report, err := resumed.Report()
	if err != nil || report.Setup.Mode != ModeDelegated || report.Bugs != (Tally{1, 1, 0}) || report.Complete {
		t.Errorf("report = %+v, %v", report, err)
	}

	if _, err := Resume(dir, questions[1:]); err == nil || !strings.Contains(err.Error(), "c01") {
		t.Errorf("error = %v, want the missing question named", err)
	}
	if _, err := Resume(t.TempDir(), questions); err == nil {
		t.Error("an empty folder passed for an exam")
	}
}

func TestCompare(t *testing.T) {
	result := func(digest string, answered bool, grade Grade) Result {
		return Result{Title: digest, Digest: digest, Attempt: 1, Answered: answered, Grade: &grade}
	}
	before := &Report{Setup: Setup{Mode: ModeNative, Reviewer: "old"}, Models: []string{"m1"}, Questions: 4, Answered: 2, NoFileRecord: true, Results: []Result{
		result("kept", true, Grade{Found: []string{"x"}, Missed: []string{"y", "u"}, Undecided: []string{"v"}, FalseAlarms: make([]Remark, 3)}),
		result("only before", true, Grade{Missed: []string{"z"}}),
		result("never", false, Grade{}),
		result("only after", false, Grade{}),
	}}
	after := &Report{Setup: Setup{Mode: ModeNative, Reviewer: "new"}, Models: []string{"m2"}, Questions: 4, Answered: 2, Results: []Result{
		result("kept", true, Grade{Found: []string{"y", "v"}, Missed: []string{"x"}, Undecided: []string{"u"}, FalseAlarms: make([]Remark, 1)}),
		result("only after", true, Grade{Found: []string{"w"}}),
		result("never", false, Grade{}),
		result("only before", false, Grade{}),
	}}
	after.Results[0].CutShort = 2
	c, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if c.Complete || c.Shared != 1 || c.Left != 3 || c.Before.Bugs != (Tally{4, 1, 1}) || c.Before.FalseAlarms != 3 || c.After.Bugs != (Tally{4, 2, 1}) || c.After.FalseAlarms != 1 ||
		!slices.Equal(c.Gained, []string{"kept: y"}) || !slices.Equal(c.Lost, []string{"kept: x"}) ||
		!slices.Equal(c.Undecided, []string{"kept: v", "kept: u"}) {
		t.Errorf("comparison = %+v", c)
	}
	for _, want := range []string{"UNFINISHED", "Before: old with m1, 2 of 4 answered", "After:  new with m2, 2 of 4 answered", "over 1 question(s); 3 without an answer",
		"False alarms:    1, was 3", "Files cut short: 2, was unknown", "Different models", "Newly found\n  kept: y", "No longer found\n  kept: x", "To check by hand first, with \"ocr exam grade\" on each\n  kept: v"} {
		if !strings.Contains(c.Text(), want) {
			t.Errorf("text lacks %q:\n%s", want, c.Text())
		}
	}
	before.Results, before.Complete, before.NoFileRecord = before.Results[:1], true, false
	after.Results, after.Complete, after.Models = after.Results[:1], true, before.Models
	after.Results[0].CutShort = 0
	if c, err = Compare(before, after); err != nil || !c.Complete || c.Left != 0 {
		t.Errorf("comparison = %+v, %v", c, err)
	}
	for _, unwanted := range []string{"UNFINISHED", "without an answer", "cut short", "Different models"} {
		if strings.Contains(c.Text(), unwanted) {
			t.Errorf("text of two finished exams has %q:\n%s", unwanted, c.Text())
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
		"complete": {stdout: `{"status":"complete","comments":[{"path":"a.go","start_line":4,"end_line":5,"content":"zero"}],"llm":{"model":"m"},"summary":{"total_tokens":7},"files":{"partly_reviewed":2,"files":[
			{"path":"a.go","state":"partly_reviewed","reason":"cut_short"},{"path":"f.go","state":"partly_reviewed","reason":"hidden_value"},{"path":"b.go","state":"missed"},{"path":"c.go","state":"left_out"},{"path":"d.lock","state":"code_only"},{"path":"e.go","state":"not_needed"}]}}`},
		"no file record":     {stdout: `{"status":"success","comments":[]}`},
		"skipped":            {stdout: `{"status":"skipped","message":"No supported files changed.","comments":[]}`, problem: "No supported files changed."},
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
				if name == "complete" && (len(answer.Comments) != 1 || answer.Model != "m" || answer.Tokens != 7 || answer.CutShort != 1 ||
					answer.NoFileRecord || !slices.Equal(answer.NotRead, []string{"b.go", "c.go", "d.lock"})) {
					t.Errorf("answer = %+v", answer)
				}
				if name == "no file record" && !answer.NoFileRecord {
					t.Error("a build without a file record passes for one that read everything")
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
