// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Mode says who reviews. The two are never added up: one measures this tool
// with its own AI, the other an agent that follows the delegation skill.
type Mode string

const (
	ModeNative    Mode = "native"
	ModeDelegated Mode = "delegated"
)

const (
	setupFile    = "exam.json"
	answersDir   = "answers"
	questionsDir = "questions"
)

// failuresBeforeStop ends a run whose reviews keep failing. Two in a row mean a
// cause they share, such as a usage limit, so going on would only burn time.
const failuresBeforeStop = 2

// Setup fixes what one exam measures. An exam resumes only with the same setup.
type Setup struct {
	Mode     Mode   `json:"mode"`
	Reviewer string `json:"reviewer"`
	// ReviewerDigest identifies the reviewing program's exact build.
	ReviewerDigest string   `json:"reviewer_digest,omitempty"`
	Args           []string `json:"args,omitempty"`
	Repeat         int      `json:"repeat"`
	// Questions maps each question's public name, such as "q01", to its digest.
	Questions map[string]string `json:"questions"`
}

// NewSetup names the questions q01, q02 and so on, in order.
func NewSetup(mode Mode, questions []*Question, repeat int) Setup {
	setup := Setup{Mode: mode, Repeat: max(repeat, 1), Questions: make(map[string]string, len(questions))}
	for i, q := range questions {
		setup.Questions[publicName(i)] = q.Digest
	}
	return setup
}

func publicName(index int) string { return fmt.Sprintf("q%02d", index+1) }

// Answer is what the reviewer said about one question.
type Answer struct {
	Comments []Finding `json:"comments"`
	// Problem is why the review didn't finish. Such an answer isn't graded.
	Problem string `json:"problem,omitempty"`
	// CutShort counts files whose review stopped early.
	CutShort int     `json:"cut_short,omitempty"`
	Model    string  `json:"model,omitempty"`
	Tokens   int64   `json:"tokens,omitempty"`
	Seconds  float64 `json:"seconds,omitempty"`
}

// Review has one question reviewed. dir is its repository.
type Review func(ctx context.Context, dir string, q *Question) (Answer, error)

// Exam is one sitting, kept in a directory so that it can stop and go on.
type Exam struct {
	dir       string
	setup     Setup
	questions []*Question
}

// Open starts an exam in dir, or picks up the one that is there.
func Open(dir string, setup Setup, questions []*Question) (*Exam, error) {
	e := &Exam{dir: dir, setup: setup, questions: questions}
	data, err := os.ReadFile(filepath.Join(dir, setupFile))
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(filepath.Join(dir, answersDir), 0o755); err != nil {
			return nil, err
		}
		return e, writeJSON(filepath.Join(dir, setupFile), setup)
	}
	if err != nil {
		return nil, err
	}
	want, err := json.MarshalIndent(setup, "", "  ")
	if err != nil {
		return nil, err
	}
	if string(data) != string(want)+"\n" {
		return nil, fmt.Errorf("%s holds an exam with other questions, options or another reviewer: choose another --out", dir)
	}
	return e, nil
}

// Resume opens the exam in dir for grading. It needs the questions it was given;
// ones added since are ignored.
func Resume(dir string, questions []*Question) (*Exam, error) {
	data, err := os.ReadFile(filepath.Join(dir, setupFile))
	if err != nil {
		return nil, fmt.Errorf("no exam in %s: %w", dir, err)
	}
	e := &Exam{dir: dir}
	if err := json.Unmarshal(data, &e.setup); err != nil {
		return nil, fmt.Errorf("%s: %w", setupFile, err)
	}
	known := make(map[string]*Question, len(questions))
	for _, q := range questions {
		known[q.Digest] = q
	}
	for i := range len(e.setup.Questions) {
		q := known[e.setup.Questions[publicName(i)]]
		if q == nil {
			return nil, fmt.Errorf("%s in %s is not one of these questions, or it changed since: pass the --questions this exam was given", publicName(i), dir)
		}
		e.questions = append(e.questions, q)
	}
	return e, nil
}

// Dir is where the exam is kept.
func (e *Exam) Dir() string { return e.dir }

type sitting struct {
	index, attempt int
}

func (e *Exam) sittings() []sitting {
	var all []sitting
	// Whole rounds first, so a run that stops early still covers every question.
	for attempt := range e.setup.Repeat {
		for index := range e.questions {
			all = append(all, sitting{index, attempt})
		}
	}
	return all
}

func (e *Exam) answerPath(s sitting) string {
	name := publicName(s.index)
	if e.setup.Repeat > 1 {
		name = fmt.Sprintf("%s-%d", name, s.attempt+1)
	}
	return filepath.Join(e.dir, answersDir, name+".json")
}

func (e *Exam) answer(s sitting) (*Answer, error) {
	path := e.answerPath(s)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var answer Answer
	if err := json.Unmarshal(data, &answer); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &answer, nil
}

// repository returns the question's repository, building it on first use.
func (e *Exam) repository(ctx context.Context, index int) (string, error) {
	dir := filepath.Join(e.dir, questionsDir, publicName(index))
	if _, err := os.Stat(dir); err == nil {
		return dir, nil
	}
	// Built aside and renamed, so a run that is stopped here leaves no half.
	partial := dir + ".partial"
	if err := os.RemoveAll(partial); err != nil {
		return "", err
	}
	if err := e.questions[index].Build(ctx, partial); err != nil {
		return "", fmt.Errorf("question %s: %w", e.questions[index].ID, err)
	}
	return dir, os.Rename(partial, dir)
}

// InstructionsFile tells an outside reviewer what to do.
const InstructionsFile = "INSTRUCTIONS.md"

const instructions = `# Code review

Review every repository under ` + "`questions/`" + `, one at a time. In each, the change to
review is the last commit: compare it with the commit before. If
` + "`questions/<name>.request.txt`" + ` exists, it says what the change was asked to do.

Use the open-code-review-delegate skill if you have it. Read only the repository
you are reviewing. Report real problems in the change, and nothing when there are
none.

Write each result, in English, to ` + "`answers/<name>.json`" + `, for example
` + "`answers/q01.json`" + `:

    {"comments": [{"path": "src/app.js", "start_line": 12, "end_line": 14, "content": "What is wrong and why"}]}

Lines are those of the changed file. With no problems, write {"comments": []}.
`

// Prepare writes every question's repository, for a reviewer that works outside
// this program.
func (e *Exam) Prepare(ctx context.Context) error {
	for index, q := range e.questions {
		dir, err := e.repository(ctx, index)
		if err != nil {
			return err
		}
		if q.Request != "" {
			if err := os.WriteFile(dir+".request.txt", []byte(q.Request+"\n"), 0o644); err != nil {
				return err
			}
		}
	}
	return os.WriteFile(filepath.Join(e.dir, InstructionsFile), []byte(instructions), 0o644)
}

// Progress is called before each review.
type Progress func(done, total int, name string)

// Run has the open questions reviewed, one at a time, at most limit of them
// when limit is above zero. It returns why it stopped early, or "".
func (e *Exam) Run(ctx context.Context, review Review, limit int, progress Progress) (string, error) {
	all := e.sittings()
	done, failures, reviewed := 0, 0, 0
	var open []sitting
	for _, s := range all {
		answer, err := e.answer(s)
		if err != nil {
			return "", err
		}
		if answer != nil && answer.Problem == "" {
			done++
		} else {
			open = append(open, s)
		}
	}
	for _, s := range open {
		if limit > 0 && reviewed == limit {
			return fmt.Sprintf("reached the limit of %d question(s) for this run", limit), nil
		}
		if progress != nil {
			progress(done, len(all), publicName(s.index))
		}
		dir, err := e.repository(ctx, s.index)
		if err != nil {
			return "", err
		}
		start := time.Now()
		answer, err := review(ctx, dir, e.questions[s.index])
		if ctx.Err() != nil {
			return "interrupted", nil
		}
		if err != nil {
			answer.Problem = cmp.Or(err.Error(), "the review failed")
		}
		reviewed++
		answer.Seconds = time.Since(start).Seconds()
		if err := writeJSON(e.answerPath(s), answer); err != nil {
			return "", err
		}
		if answer.Problem == "" {
			done++
			failures = 0
			continue
		}
		if errors.Is(err, ErrLimited) {
			return answer.Problem, nil
		}
		if failures++; failures == failuresBeforeStop {
			return fmt.Sprintf("%d reviews in a row didn't finish: %s", failures, answer.Problem), nil
		}
	}
	return "", nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	partial := path + ".partial"
	if err := os.WriteFile(partial, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(partial, path)
}

// Report grades every answer there is.
func (e *Exam) Report() (*Report, error) {
	r := &Report{Setup: e.setup, Areas: map[string]Tally{}}
	for _, s := range e.sittings() {
		q := e.questions[s.index]
		r.Questions++
		result := Result{Name: publicName(s.index), ID: q.ID, Title: q.Title, Kind: q.Kind, Area: q.Area, Digest: q.Digest, Attempt: s.attempt + 1}
		answer, err := e.answer(s)
		if err != nil {
			return nil, err
		}
		if answer == nil || answer.Problem != "" {
			result.Problem = "not answered yet"
			if answer != nil {
				result.Problem = answer.Problem
			}
			r.Results = append(r.Results, result)
			continue
		}
		grade := q.GradeFindings(answer.Comments)
		result.Answered, result.Grade = true, &grade
		r.add(result, *answer)
	}
	slices.Sort(r.Models)
	r.Complete = r.Answered == r.Questions
	return r, nil
}
