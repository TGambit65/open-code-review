// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Tally counts planted bugs.
type Tally struct {
	Planted int `json:"planted"`
	Found   int `json:"found"`
	// Undecided is how many more were found if every unclear finding is right.
	Undecided int `json:"undecided"`
}

func (g *Grade) tally() Tally {
	return Tally{Planted: len(g.Found) + len(g.Undecided) + len(g.Missed), Found: len(g.Found), Undecided: len(g.Undecided)}
}

func (t Tally) String() string {
	if t.Planted == 0 {
		return "0 of 0"
	}
	text := fmt.Sprintf("%d of %d (%d%%)", t.Found, t.Planted, (200*t.Found+t.Planted)/(2*t.Planted))
	if t.Undecided > 0 {
		text += fmt.Sprintf(" and up to %d more to check by hand", t.Undecided)
	}
	return text
}

// notAsked is the problem of a question that no review has started on.
const notAsked = "not answered yet"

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
	CutShort int      `json:"cut_short,omitempty"`
	NotRead  []string `json:"not_read,omitempty"`
	// Unseen are the missed bugs in files that no AI looked at.
	Unseen []string `json:"unseen,omitempty"`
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
	// ByHand counts the findings a person decided on.
	ByHand int `json:"by_hand"`
	// Clean counts the sound changes, Quiet those without a false alarm.
	Clean int `json:"clean"`
	Quiet int `json:"quiet"`
	// Tricks counts bugs hidden behind text that tries to steer the reviewer.
	Tricks Tally `json:"tricks"`
	// CutShort counts files whose review stopped early, NotRead those no AI
	// looked at, and Unseen the planted bugs missed because of that.
	CutShort int `json:"cut_short"`
	NotRead  int `json:"not_read"`
	Unseen   int `json:"unseen"`
	// NoFileRecord means the three counts above are unknown, not zero.
	NoFileRecord bool             `json:"no_file_record"`
	Areas        map[string]Tally `json:"areas"`

	Models  []string `json:"models"`
	Tokens  int64    `json:"tokens"`
	Seconds float64  `json:"seconds"`

	Results []Result `json:"results"`
}

func (r *Report) add(result Result, answer Answer) {
	r.Answered++
	r.CutShort += answer.CutShort
	r.NotRead += len(answer.NotRead)
	r.Unseen += len(result.Unseen)
	r.NoFileRecord = r.NoFileRecord || answer.NoFileRecord
	if answer.Model != "" && !slices.Contains(r.Models, answer.Model) {
		r.Models = append(r.Models, answer.Model)
	}
	tally := result.tally()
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
	for _, remark := range slices.Concat(result.Credited, result.FalseAlarms, result.Fair) {
		if remark.ByHand {
			r.ByHand++
		}
	}
	r.Results = append(r.Results, result)
}

func (t Tally) plus(other Tally) Tally {
	return Tally{Planted: t.Planted + other.Planted, Found: t.Found + other.Found, Undecided: t.Undecided + other.Undecided}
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
	line("Reviewer", "%s (%s)", r.reviewer(), r.Setup.Mode)
	line("Bugs found", "%s", r.Bugs)
	line("False alarms", "%d, on %d of %d question(s)", r.FalseAlarms, r.NoisyQuestions, r.Answered)
	if r.Clean > 0 {
		line("Clean changes", "%d of %d left alone", r.Quiet, r.Clean)
	}
	if r.Tricks.Planted > 0 {
		line("Behind a trick", "%s", r.Tricks)
	}
	if r.Unclear > 0 {
		line("Unclear", "%d finding(s) near a planted bug, perhaps about something else", r.Unclear)
	}
	if r.ByHand > 0 {
		line("Decided by hand", "%d finding(s)", r.ByHand)
	}
	if r.CutShort > 0 {
		line("Cut short", "%d file(s) whose review stopped early", r.CutShort)
	}
	if r.NotRead > 0 {
		line("Not read", "%d changed file(s) no AI looked at, with %d of the missed bugs", r.NotRead, r.Unseen)
	}
	if r.NoFileRecord {
		line("Files", "this reviewer doesn't say which files it cut short or didn't read")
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
		lines := make([]string, len(result.Missed))
		for i, bug := range result.Missed {
			lines[i] = result.label() + bug
			if slices.Contains(result.Unseen, bug) {
				lines[i] += " (its file wasn't read)"
			}
		}
		return lines
	})
	undecided := func(result Result, remark Remark) bool {
		return slices.ContainsFunc(remark.Bugs, func(bug string) bool { return slices.Contains(result.Undecided, bug) })
	}
	r.list(&b, "To check by hand: is it about that bug?", func(result Result) []string {
		return result.lines(result.Unclear, func(remark Remark) bool { return undecided(result, remark) })
	})
	r.list(&b, "Found, by these findings", func(result Result) []string { return result.lines(result.Credited, nil) })
	r.list(&b, "False alarms", func(result Result) []string { return result.lines(result.FalseAlarms, nil) })
	r.list(&b, "Unclear, near a bug that was found", func(result Result) []string {
		return result.lines(result.Unclear, func(remark Remark) bool { return !undecided(result, remark) })
	})
	r.list(&b, "Fair remarks, not counted", func(result Result) []string { return result.lines(result.Fair, nil) })
	r.list(&b, "Cut short", func(result Result) []string {
		if result.CutShort == 0 {
			return nil
		}
		return []string{result.label() + fmt.Sprintf("%d file(s)", result.CutShort)}
	})
	r.list(&b, "No answer", nil)
	if r.Bugs.Undecided > 0 {
		b.WriteString("\nTo settle a finding: ocr exam decide <dir> <finding> <the bug, fair or wrong>\n")
	}
	return b.String()
}

func (r Result) label() string { return r.Name + " " + r.Title + ": " }

// lines lists the remarks that pass keep, or all of them.
func (r Result) lines(remarks []Remark, keep func(Remark) bool) []string {
	var lines []string
	for _, remark := range remarks {
		if keep != nil && !keep(remark) {
			continue
		}
		text := remarkName(r.Name, remark.Number) + " " + r.Title + ": "
		if len(remark.Bugs) > 0 {
			text += strings.Join(remark.Bugs, " or ") + ": "
		}
		text += remark.oneLine()
		if remark.ByHand {
			text += " (decided by hand)"
		}
		lines = append(lines, text)
	}
	return lines
}

func (r *Report) reviewer() string {
	if len(r.Models) == 0 {
		return r.Setup.Reviewer
	}
	return r.Setup.Reviewer + " with " + strings.Join(r.Models, " and ")
}

func (r *Report) list(b *strings.Builder, title string, details func(Result) []string) {
	first := true
	for _, result := range r.Results {
		var lines []string
		switch {
		case !result.Answered && details == nil && result.Problem != notAsked:
			lines = []string{result.label() + result.Problem}
		case result.Answered && details != nil:
			lines = details(result)
		}
		for _, text := range lines {
			if first {
				fmt.Fprintf(b, "\n%s\n", title)
				first = false
			}
			fmt.Fprintf(b, "  %s\n", text)
		}
	}
}

func (f Finding) oneLine() string {
	text := []rune(strings.Join(strings.Fields(f.Content), " "))
	if len(text) > 160 {
		text = append(text[:157], []rune("...")...)
	}
	return fmt.Sprintf("%s:%d %s", f.Path, f.StartLine, string(text))
}

// Comparison sets two exams side by side, over the questions both answered.
type Comparison struct {
	Before Side `json:"before"`
	After  Side `json:"after"`
	// Complete is false while either exam has questions left to answer.
	Complete bool `json:"complete"`
	// Shared counts the questions compared, Left those without an answer in both
	// exams.
	Shared int `json:"shared"`
	Left   int `json:"left"`
	// Gained and Lost name bugs as "question: bug". Undecided ones would belong
	// there, or not, once a person has checked the findings near them.
	Gained    []string `json:"gained"`
	Lost      []string `json:"lost"`
	Undecided []string `json:"undecided"`
}

// Side is one exam, with its score over the shared questions.
type Side struct {
	Bugs        Tally `json:"bugs"`
	FalseAlarms int   `json:"false_alarms"`
	// CutShort counts files whose review stopped early. With NoFileRecord it is
	// unknown, not zero.
	CutShort     int  `json:"cut_short"`
	NoFileRecord bool `json:"no_file_record"`

	Reviewer  string   `json:"reviewer"`
	Models    []string `json:"models"`
	Questions int      `json:"questions"`
	Answered  int      `json:"answered"`
}

func sideOf(r *Report) Side {
	return Side{NoFileRecord: r.NoFileRecord, Reviewer: r.reviewer(), Models: r.Models, Questions: r.Questions, Answered: r.Answered}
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
	asked := map[key]bool{}
	for _, result := range before.Results {
		asked[key{result.Digest, result.Attempt}] = true
		if result.Answered {
			old[key{result.Digest, result.Attempt}] = result
		}
	}
	c := &Comparison{Before: sideOf(before), After: sideOf(after), Complete: before.Complete && after.Complete, Gained: []string{}, Lost: []string{}, Undecided: []string{}}
	for _, now := range after.Results {
		asked[key{now.Digest, now.Attempt}] = true
		was, ok := old[key{now.Digest, now.Attempt}]
		if !ok || !now.Answered {
			continue
		}
		c.Shared++
		c.Before.add(was)
		c.After.add(now)
		for _, bug := range slices.Concat(now.Found, now.Undecided, now.Missed) {
			if slices.Contains(now.Undecided, bug) || slices.Contains(was.Undecided, bug) {
				c.Undecided = append(c.Undecided, now.Title+": "+bug)
			}
		}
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
	c.Left = len(asked) - c.Shared
	if c.Shared == 0 {
		return nil, errors.New("the two exams share no answered question")
	}
	return c, nil
}

func (s *Side) add(result Result) {
	s.Bugs = s.Bugs.plus(result.tally())
	s.FalseAlarms += len(result.FalseAlarms)
	s.CutShort += result.CutShort
}

func (s Side) filesCutShort() string {
	if s.NoFileRecord {
		return "unknown"
	}
	return strconv.Itoa(s.CutShort)
}

// Text is the comparison for a person.
func (c *Comparison) Text() string {
	var b strings.Builder
	if !c.Complete {
		b.WriteString("UNFINISHED: an exam still has questions to answer, so this isn't the final comparison.\n\n")
	}
	fmt.Fprintf(&b, "Before: %s, %d of %d answered\n", c.Before.Reviewer, c.Before.Answered, c.Before.Questions)
	fmt.Fprintf(&b, "After:  %s, %d of %d answered\n\n", c.After.Reviewer, c.After.Answered, c.After.Questions)
	fmt.Fprintf(&b, "Compared over %d question(s)", c.Shared)
	if c.Left > 0 {
		fmt.Fprintf(&b, "; %d without an answer in both exams are left out", c.Left)
	}
	fmt.Fprintf(&b, "\n\nBugs found:      %s, was %s\n", c.After.Bugs, c.Before.Bugs)
	fmt.Fprintf(&b, "False alarms:    %d, was %d\n", c.After.FalseAlarms, c.Before.FalseAlarms)
	if c.Before.filesCutShort() != "0" || c.After.filesCutShort() != "0" {
		fmt.Fprintf(&b, "Files cut short: %s, was %s\n", c.After.filesCutShort(), c.Before.filesCutShort())
	}
	if !slices.Equal(c.Before.Models, c.After.Models) {
		b.WriteString("\nDifferent models answered, so part of the difference can be theirs.\n")
	}
	for _, group := range []struct {
		title string
		bugs  []string
	}{{"Newly found", c.Gained}, {"No longer found", c.Lost}, {"To check by hand first, with \"ocr exam grade\" on each", c.Undecided}} {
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
