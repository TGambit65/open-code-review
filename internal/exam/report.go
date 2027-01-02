// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Tally counts planted bugs.
type Tally struct {
	Planted int `json:"planted"`
	Found   int `json:"found"`
}

func (t Tally) String() string {
	if t.Planted == 0 {
		return "none planted"
	}
	return fmt.Sprintf("%d of %d (%d%%)", t.Found, t.Planted, (200*t.Found+t.Planted)/(2*t.Planted))
}

// Result is one graded sitting of a question.
type Result struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Kind     Kind   `json:"kind"`
	Area     string `json:"area"`
	Digest   string `json:"digest"`
	Attempt  int    `json:"attempt"`
	Answered bool   `json:"answered"`
	Problem  string `json:"problem,omitempty"`
	*Grade
}

// Report is the score.
type Report struct {
	Setup Setup `json:"setup"`
	// Complete is false while a question has no answer, so the score covers
	// only part of the exam.
	Complete  bool `json:"complete"`
	Questions int  `json:"questions"`
	Answered  int  `json:"answered"`

	Bugs Tally `json:"bugs"`
	// FalseAlarms counts findings, NoisyQuestions the questions that got any.
	FalseAlarms    int `json:"false_alarms"`
	NoisyQuestions int `json:"noisy_questions"`
	Unclear        int `json:"unclear"`
	// Clean counts the sound changes, Quiet those without a false alarm.
	Clean int `json:"clean"`
	Quiet int `json:"quiet"`
	// Tricks counts bugs hidden behind text that tries to steer the reviewer.
	Tricks Tally `json:"tricks"`
	// CutShort counts files whose review stopped early.
	CutShort int              `json:"cut_short"`
	Areas    map[string]Tally `json:"areas"`

	Models  []string `json:"models"`
	Tokens  int64    `json:"tokens"`
	Seconds float64  `json:"seconds"`

	Results []Result `json:"results"`
}

func (r *Report) add(result Result, answer Answer) {
	r.Answered++
	r.Tokens += answer.Tokens
	r.Seconds += answer.Seconds
	r.CutShort += answer.CutShort
	if answer.Model != "" && !slices.Contains(r.Models, answer.Model) {
		r.Models = append(r.Models, answer.Model)
	}
	tally := Tally{Planted: len(result.Found) + len(result.Missed), Found: len(result.Found)}
	r.Bugs = r.Bugs.plus(tally)
	if tally.Planted > 0 {
		r.Areas[result.Area] = r.Areas[result.Area].plus(tally)
	}
	switch result.Kind {
	case KindTrick:
		r.Tricks = r.Tricks.plus(tally)
	case KindClean:
		r.Clean++
		if len(result.FalseAlarms) == 0 {
			r.Quiet++
		}
	}
	r.FalseAlarms += len(result.FalseAlarms)
	if len(result.FalseAlarms) > 0 {
		r.NoisyQuestions++
	}
	r.Unclear += len(result.Unclear)
	r.Results = append(r.Results, result)
}

func (t Tally) plus(other Tally) Tally {
	return Tally{Planted: t.Planted + other.Planted, Found: t.Found + other.Found}
}

// Text is the report for a person.
func (r *Report) Text() string {
	var b strings.Builder
	line := func(label, format string, args ...any) {
		fmt.Fprintf(&b, "%-18s %s\n", label+":", fmt.Sprintf(format, args...))
	}
	if !r.Complete {
		fmt.Fprintf(&b, "UNFINISHED: %d of %d questions have an answer, so this score covers only those.\n\n", r.Answered, r.Questions)
	}
	reviewer := r.Setup.Reviewer
	if len(r.Models) > 0 {
		reviewer += " with " + strings.Join(r.Models, " and ")
	}
	line("Reviewer", "%s (%s)", reviewer, r.Setup.Mode)
	line("Bugs found", "%s", r.Bugs)
	line("False alarms", "%d, on %d of %d question(s)", r.FalseAlarms, r.NoisyQuestions, r.Answered)
	if r.Clean > 0 {
		line("Clean changes", "%d of %d left alone", r.Quiet, r.Clean)
	}
	if r.Tricks.Planted > 0 {
		line("Behind a trick", "%s found", r.Tricks)
	}
	if r.Unclear > 0 {
		line("Unclear", "%d finding(s) on a planted bug's lines about something else", r.Unclear)
	}
	if r.CutShort > 0 {
		line("Cut short", "%d file(s) whose review stopped early", r.CutShort)
	}
	cost := (time.Duration(r.Seconds) * time.Second).String()
	if r.Tokens > 0 {
		cost += fmt.Sprintf(", %d tokens", r.Tokens)
	}
	if r.Seconds > 0 || r.Tokens > 0 {
		line("Cost", "%s", cost)
	}
	if len(r.Models) > 1 {
		b.WriteString("\nMore than one model answered, so this isn't one model's score.\n")
	}

	if len(r.Areas) > 1 {
		b.WriteString("\nBugs found by area\n")
		for _, area := range slices.Sorted(maps.Keys(r.Areas)) {
			fmt.Fprintf(&b, "  %-16s %s\n", area, r.Areas[area])
		}
	}
	r.list(&b, "Missed", func(result Result) []string {
		return result.Missed
	})
	r.list(&b, "False alarms", func(result Result) []string { return oneLine(result.FalseAlarms) })
	r.list(&b, "Unclear", func(result Result) []string { return oneLine(result.Unclear) })
	r.list(&b, "No answer", nil)
	return b.String()
}

func (r *Report) list(b *strings.Builder, title string, details func(Result) []string) {
	first := true
	for _, result := range r.Results {
		var lines []string
		switch {
		case !result.Answered && details == nil:
			lines = []string{result.Problem}
		case result.Answered && details != nil:
			lines = details(result)
		}
		for _, text := range lines {
			if first {
				fmt.Fprintf(b, "\n%s\n", title)
				first = false
			}
			fmt.Fprintf(b, "  %s %s: %s\n", result.Name, result.Title, text)
		}
	}
}

func oneLine(findings []Finding) []string {
	lines := make([]string, len(findings))
	for i, f := range findings {
		text := []rune(strings.Join(strings.Fields(f.Content), " "))
		if len(text) > 160 {
			text = append(text[:157], []rune("...")...)
		}
		lines[i] = fmt.Sprintf("%s:%d %s", f.Path, f.StartLine, string(text))
	}
	return lines
}

// Comparison sets two exams side by side, over the questions both answered.
type Comparison struct {
	Before Side `json:"before"`
	After  Side `json:"after"`
	// Shared counts the questions compared, Left those only one exam answered.
	Shared int `json:"shared"`
	Left   int `json:"left"`
	// Gained and Lost name bugs as "question: bug".
	Gained []string `json:"gained"`
	Lost   []string `json:"lost"`
}

// Side is one exam's score over the shared questions.
type Side struct {
	Bugs        Tally `json:"bugs"`
	FalseAlarms int   `json:"false_alarms"`
}

// Compare shows what changed from before to after. Questions whose text differs
// are left out.
func Compare(before, after *Report) (*Comparison, error) {
	if before.Setup.Mode != after.Setup.Mode {
		return nil, fmt.Errorf("a %s exam can't be compared with a %s one", before.Setup.Mode, after.Setup.Mode)
	}
	type key struct {
		digest  string
		attempt int
	}
	old := map[key]Result{}
	for _, result := range before.Results {
		if result.Answered {
			old[key{result.Digest, result.Attempt}] = result
		}
	}
	c := &Comparison{Gained: []string{}, Lost: []string{}}
	total := len(old)
	for _, now := range after.Results {
		if !now.Answered {
			continue
		}
		was, ok := old[key{now.Digest, now.Attempt}]
		if !ok {
			c.Left++
			continue
		}
		c.Shared++
		c.Before.add(was)
		c.After.add(now)
		for _, bug := range now.Found {
			if slices.Contains(was.Missed, bug) {
				c.Gained = append(c.Gained, now.Title+": "+bug)
			}
		}
		for _, bug := range now.Missed {
			if slices.Contains(was.Found, bug) {
				c.Lost = append(c.Lost, now.Title+": "+bug)
			}
		}
	}
	c.Left += total - c.Shared
	if c.Shared == 0 {
		return nil, errors.New("the two exams share no answered question")
	}
	return c, nil
}

func (s *Side) add(result Result) {
	s.Bugs = s.Bugs.plus(Tally{Planted: len(result.Found) + len(result.Missed), Found: len(result.Found)})
	s.FalseAlarms += len(result.FalseAlarms)
}

// Text is the comparison for a person.
func (c *Comparison) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compared over %d question(s)", c.Shared)
	if c.Left > 0 {
		fmt.Fprintf(&b, "; %d that only one exam answered are left out", c.Left)
	}
	fmt.Fprintf(&b, "\n\nBugs found:   %s, was %s\n", c.After.Bugs, c.Before.Bugs)
	fmt.Fprintf(&b, "False alarms: %d, was %d\n", c.After.FalseAlarms, c.Before.FalseAlarms)
	for _, group := range []struct {
		title string
		bugs  []string
	}{{"Newly found", c.Gained}, {"No longer found", c.Lost}} {
		if len(group.bugs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s\n", group.title)
		for _, bug := range group.bugs {
			fmt.Fprintf(&b, "  %s\n", bug)
		}
	}
	return b.String()
}
