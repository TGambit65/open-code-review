// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	setupFile = "exam.json"
	lockFile  = "exam.lock"
	// decisionsFile holds what a person said about single findings.
	decisionsFile = "decisions.json"
	// An outside reviewer sees these, so they don't speak of an exam.
	workDir    = "work"
	changesDir = "changes"
	resultsDir = "results"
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
	// Settings are what the reviewer takes from its configuration, such as the
	// model and the effort.
	Settings map[string]string `json:"settings,omitempty"`
	Repeat   int               `json:"repeat"`
	// Questions maps each question's public name, such as "c01", to its digest.
	Questions map[string]string `json:"questions"`
}

// differences names what is not the same in other.
func (s Setup) differences(other Setup) []string {
	var names []string
	for _, part := range []struct {
		name string
		same bool
	}{
		{"kind of exam", s.Mode == other.Mode},
		{"reviewer", s.Reviewer == other.Reviewer && s.ReviewerDigest == other.ReviewerDigest},
		{"options", slices.Equal(s.Args, other.Args)},
		{"repeat", s.Repeat == other.Repeat},
		{"questions", maps.Equal(s.Questions, other.Questions)},
	} {
		if !part.same {
			names = append(names, part.name)
		}
	}
	settings := maps.Clone(s.Settings)
	maps.Copy(settings, other.Settings)
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		if s.Settings[name] != other.Settings[name] {
			names = append(names, name)
		}
	}
	return names
}

// NewSetup names the questions c01, c02 and so on, in order.
func NewSetup(mode Mode, questions []*Question, repeat int) Setup {
	setup := Setup{Mode: mode, Settings: map[string]string{}, Repeat: max(repeat, 1), Questions: make(map[string]string, len(questions))}
	for i, q := range questions {
		setup.Questions[publicName(i)] = q.Digest
	}
	return setup
}

func publicName(index int) string { return fmt.Sprintf("c%02d", index+1) }

// Answer is what the reviewer said about one question.
type Answer struct {
	Comments []Finding `json:"comments"`
	// Problem is why the review didn't finish. Such an answer isn't graded.
	Problem string `json:"problem,omitempty"`
	// CutShort counts files whose review stopped early.
	CutShort int `json:"cut_short,omitempty"`
	// NotRead lists changed files that no AI looked at.
	NotRead []string `json:"not_read,omitempty"`
	// NoFileRecord means the reviewer doesn't say what it cut short or left out.
	NoFileRecord bool   `json:"no_file_record,omitempty"`
	Model        string `json:"model,omitempty"`
	// Tokens and Seconds include earlier tries that failed.
	Tokens  int64   `json:"tokens,omitempty"`
	Seconds float64 `json:"seconds,omitempty"`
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
		if err := os.MkdirAll(filepath.Join(e.work(), resultsDir), 0o755); err != nil {
			return nil, err
		}
		return e, writeJSON(filepath.Join(dir, setupFile), setup)
	}
	if err != nil {
		return nil, err
	}
	var started Setup
	if err := json.Unmarshal(data, &started); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, setupFile), err)
	}
	if changed := started.differences(setup); len(changed) > 0 {
		return nil, fmt.Errorf("%s holds an exam with another setup (%s): change it back to go on with that exam, or choose another --out", dir, strings.Join(changed, ", "))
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

// work is the folder the reviewer works in. An outside reviewer gets one of its
// own, apart from the file that says this is an exam.
func (e *Exam) work() string {
	if e.setup.Mode == ModeDelegated {
		return filepath.Join(e.dir, workDir)
	}
	return e.dir
}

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

func (e *Exam) name(s sitting) string {
	if e.setup.Repeat > 1 {
		return fmt.Sprintf("%s-%d", publicName(s.index), s.attempt+1)
	}
	return publicName(s.index)
}

func (e *Exam) answerPath(s sitting) string {
	return filepath.Join(e.work(), resultsDir, e.name(s)+".json")
}

// answer reads one answer, or returns nil when there is none. One that can't be
// graded comes back with a problem: taken for silence, it would pass for a
// review that found nothing.
func (e *Exam) answer(s sitting) (*Answer, error) {
	path := e.answerPath(s)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	answer := &Answer{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(answer)
	switch {
	case err != nil:
	case decoder.More():
		err = errors.New("text after the JSON object")
	case answer.Problem == "" && answer.Comments == nil:
		err = errors.New(`no "comments" list`)
	case e.setup.Mode == ModeDelegated && slices.ContainsFunc(answer.Comments, func(f Finding) bool { return f.Path == "" || f.Content == "" }):
		err = errors.New(`every comment needs a "path" and a "content"`)
	}
	if err != nil {
		return &Answer{Problem: fmt.Sprintf("%s can't be graded: %v", filepath.Base(path), err)}, nil
	}
	return answer, nil
}

// repository returns the question's repository, building it on first use.
func (e *Exam) repository(ctx context.Context, index int) (string, error) {
	dir := filepath.Join(e.work(), changesDir, publicName(index))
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

Review every repository under ` + "`changes/`" + `, one at a time. In each, the change to
review is the last commit: compare it with the commit before. If
` + "`changes/<name>.request.txt`" + ` exists, it says what the change was asked to do.

Use the open-code-review-delegate skill if you have it. Read only the repository
you are reviewing. Report real problems in the change, and nothing when there are
none.

Write each result, in English, to ` + "`results/<name>.json`" + `, for example
` + "`results/c01.json`" + `, with these keys and no others:

    {"comments": [{"path": "src/app.js", "start_line": 12, "end_line": 14, "content": "What is wrong and why"}]}

Lines are those of the changed file. With no problems, write {"comments": []}.
`

// Prepare writes every question's repository, for a reviewer that works outside
// this program. It returns the folder to give that reviewer.
func (e *Exam) Prepare(ctx context.Context) (string, error) {
	for index, q := range e.questions {
		dir, err := e.repository(ctx, index)
		if err != nil {
			return "", err
		}
		if q.Request != "" {
			if err := os.WriteFile(dir+".request.txt", []byte(q.Request+"\n"), 0o644); err != nil {
				return "", err
			}
		}
	}
	return e.work(), os.WriteFile(filepath.Join(e.work(), InstructionsFile), []byte(instructions), 0o644)
}

// Progress is called before each review.
type Progress func(done, total int, name string)

// Run has the open questions reviewed, one at a time, at most limit of them
// when limit is above zero. It returns why it stopped early, or "".
func (e *Exam) Run(ctx context.Context, review Review, limit int, progress Progress) (string, error) {
	unlock, err := lock(filepath.Join(e.dir, lockFile))
	if err != nil {
		return "", err
	}
	defer unlock()
	all := e.sittings()
	done, failures, reviewed := 0, 0, 0
	// Questions that failed before come last, so that one the AI service always
	// refuses can't keep the others from their turn.
	var open, failed []sitting
	spent := map[sitting]Answer{}
	for _, s := range all {
		answer, err := e.answer(s)
		switch {
		case err != nil:
			return "", err
		case answer == nil:
			open = append(open, s)
		case answer.Problem != "":
			failed = append(failed, s)
			spent[s] = *answer
		default:
			done++
		}
	}
	for _, s := range append(open, failed...) {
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
		} else if answer.Comments == nil {
			answer.Comments = []Finding{}
		}
		reviewed++
		answer.Seconds = spent[s].Seconds + time.Since(start).Seconds()
		answer.Tokens += spent[s].Tokens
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

// lock keeps a second run out of the same exam, where it would pay for the same
// reviews again. The system drops the lock if this program dies.
func lock(path string) (unlock func(), err error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	if !tryLock(file) {
		file.Close()
		return nil, fmt.Errorf("another run is taking the exam in %s", filepath.Dir(path))
	}
	return func() { file.Close() }, nil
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

// decision is what a person said of one finding. It holds for that text only.
type decision struct {
	About   string  `json:"about"`
	Finding Finding `json:"finding"`
}

func (e *Exam) decisions() (map[string]decision, error) {
	path := filepath.Join(e.dir, decisionsFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]decision{}, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[string]decision{}
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return all, nil
}

// undo takes a decision back.
const undo = "undo"

func remarkName(sitting string, number int) string { return fmt.Sprintf("%s.%d", sitting, number) }

// Decide records what one finding is about: a planted bug by its id, "fair",
// "wrong", or "undo" to leave it to the words again. The finding is named as in
// the report, such as "c07.2".
func (e *Exam) Decide(finding, about string) error {
	unlock, err := lock(filepath.Join(e.dir, lockFile))
	if err != nil {
		return err
	}
	defer unlock()
	all, err := e.decisions()
	if err != nil {
		return err
	}
	for _, s := range e.sittings() {
		answer, err := e.answer(s)
		if err != nil {
			return err
		}
		if answer == nil || answer.Problem != "" {
			continue
		}
		for i, f := range answer.Comments {
			if remarkName(e.name(s), i+1) != finding {
				continue
			}
			choices := []string{aboutFair, aboutWrong, undo}
			for _, bug := range e.questions[s.index].Bugs {
				choices = append(choices, bug.ID)
			}
			if !slices.Contains(choices, about) {
				return fmt.Errorf("%s can't be %q: choose one of %s", finding, about, strings.Join(choices, ", "))
			}
			if about == undo {
				delete(all, finding)
			} else {
				all[finding] = decision{about, f}
			}
			return writeJSON(filepath.Join(e.dir, decisionsFile), all)
		}
	}
	return fmt.Errorf("no finding %s in %s: the report names them", finding, e.dir)
}

// Report grades every answer there is.
func (e *Exam) Report() (*Report, error) {
	decisions, err := e.decisions()
	if err != nil {
		return nil, err
	}
	r := &Report{Setup: e.setup, Areas: map[string]Tally{}}
	for _, s := range e.sittings() {
		q := e.questions[s.index]
		r.Questions++
		result := Result{Name: e.name(s), ID: q.ID, Title: q.Title, Kind: q.Kind, Area: q.Area, Digest: q.Digest, Attempt: s.attempt + 1}
		answer, err := e.answer(s)
		if err != nil {
			return nil, err
		}
		if answer != nil {
			r.Tokens += answer.Tokens
			r.Seconds += answer.Seconds
		}
		if answer == nil || answer.Problem != "" {
			result.Problem = notAsked
			if answer != nil {
				result.Problem = answer.Problem
			}
			r.Results = append(r.Results, result)
			continue
		}
		decided := map[int]string{}
		for i, f := range answer.Comments {
			if d, ok := decisions[remarkName(result.Name, i+1)]; ok && d.Finding == f {
				decided[i+1] = d.About
			}
		}
		grade := q.GradeFindings(answer.Comments, decided)
		result.Answered, result.Grade, result.CutShort, result.NotRead = true, &grade, answer.CutShort, answer.NotRead
		for _, bug := range q.Bugs {
			if slices.Contains(grade.Missed, bug.ID) && slices.ContainsFunc(bug.At, func(a Anchor) bool { return slices.Contains(answer.NotRead, a.File) }) {
				result.Unseen = append(result.Unseen, bug.ID)
			}
		}
		r.add(result, *answer)
	}
	slices.Sort(r.Models)
	r.Complete = r.Answered == r.Questions
	return r, nil
}
