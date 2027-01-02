// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// lineSlack is how far from a planted bug a finding may point and still be
// about it. A missing call, for one, can be reported on either side of the gap.
const lineSlack = 3

// Finding is one remark by the reviewer, in the shape `ocr review` prints.
type Finding struct {
	Path       string `json:"path"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	Content    string `json:"content"`
	Severity   string `json:"severity,omitempty"`
	Category   string `json:"category,omitempty"`
	Suggestion string `json:"suggestion_code,omitempty"`
}

// Grade is the outcome of one question. Every finding ends up in exactly one
// of its lists, so a person can check the score.
type Grade struct {
	Found []string `json:"found,omitempty"`
	// Undecided bugs have only an unclear finding, so whether they were found is
	// for a person to say.
	Undecided []string `json:"undecided,omitempty"`
	Missed    []string `json:"missed,omitempty"`
	// Credited are the findings that count.
	Credited []Remark `json:"credited,omitempty"`
	// FalseAlarms point somewhere with nothing wrong.
	FalseAlarms []Remark `json:"false_alarms,omitempty"`
	// Unclear findings point at a planted bug but use none of its words, or point
	// at no line in a bug's file and don't say which bug they are about. They count
	// neither for nor against the reviewer.
	Unclear []Remark `json:"unclear,omitempty"`
	// Fair findings point at a place the question lists as fine to remark on.
	Fair []Remark `json:"fair,omitempty"`
}

// Remark is a graded finding.
type Remark struct {
	// Number is its place in the answer, from 1.
	Number int `json:"number"`
	// Bugs are the planted bugs it is about, or may be about when it is unclear.
	Bugs []string `json:"bugs,omitempty"`
	// ByHand means a person said what it is about.
	ByHand bool `json:"by_hand,omitempty"`
	Finding
}

// What a person can say of a finding that is about no planted bug.
const (
	aboutWrong = "wrong"
	aboutFair  = "fair"
)

// GradeFindings compares a reviewer's findings with the question's answer.
// Decided holds what a person said of a finding, by its number.
func (q *Question) GradeFindings(findings []Finding, decided map[int]string) Grade {
	var grade Grade
	found, open := make([]bool, len(q.Bugs)), make([]bool, len(q.Bugs))
	for i, finding := range findings {
		near, distance := q.nearest(finding)
		about := slices.DeleteFunc(slices.Clone(near), func(i int) bool { return !finding.mentions(q.Bugs[i].Words) })
		remark := func(bugs []int, mark []bool) Remark {
			r := Remark{Number: i + 1, Finding: finding}
			for _, bug := range bugs {
				mark[bug] = true
				r.Bugs = append(r.Bugs, q.Bugs[bug].ID)
			}
			return r
		}
		if said, ok := decided[i+1]; ok {
			r := remark(nil, nil)
			if bug := slices.IndexFunc(q.Bugs, func(b Bug) bool { return b.ID == said }); bug >= 0 {
				r = remark([]int{bug}, found)
			}
			r.ByHand = true
			switch {
			case r.Bugs != nil:
				grade.Credited = append(grade.Credited, r)
			case said == aboutFair:
				grade.Fair = append(grade.Fair, r)
			default:
				grade.FalseAlarms = append(grade.FalseAlarms, r)
			}
			continue
		}
		switch fine := finding.distance(q.Fine); {
		case len(about) == 1, len(about) > 1 && finding.located():
			grade.Credited = append(grade.Credited, remark(about, found))
		case len(about) > 1:
			grade.Unclear = append(grade.Unclear, remark(about, open))
		case finding.located() && fine <= lineSlack && fine < distance:
			grade.Fair = append(grade.Fair, remark(nil, nil))
		case len(near) > 0:
			grade.Unclear = append(grade.Unclear, remark(q.within(finding), open))
		default:
			grade.FalseAlarms = append(grade.FalseAlarms, remark(nil, nil))
		}
	}
	for i, bug := range q.Bugs {
		switch {
		case found[i]:
			grade.Found = append(grade.Found, bug.ID)
		case open[i]:
			grade.Undecided = append(grade.Undecided, bug.ID)
		default:
			grade.Missed = append(grade.Missed, bug.ID)
		}
	}
	return grade
}

// within returns every bug close enough for a finding to be about it. The
// nearest one alone gets credit, but a person may know better.
func (q *Question) within(f Finding) []int {
	var bugs []int
	for i, bug := range q.Bugs {
		if f.distance(bug.At) <= lineSlack {
			bugs = append(bugs, i)
		}
	}
	return bugs
}

// nearest returns the bugs a finding can be about, and how far away they are.
// Only the closest count: a finding that points straight at one bug is not about
// its neighbour too. One with no line can be about any bug in its file.
func (q *Question) nearest(f Finding) (bugs []int, distance int) {
	distance = lineSlack + 1
	for i, bug := range q.Bugs {
		switch d := f.distance(bug.At); {
		case d > lineSlack || d > distance:
		case d < distance:
			bugs, distance = []int{i}, d
		default:
			bugs = append(bugs, i)
		}
	}
	return bugs, distance
}

func (f Finding) located() bool { return f.StartLine > 0 }

// distance is how many lines lie between the finding and the closest anchor. It
// is 0 for a finding with no line, and far for one in another file.
func (f Finding) distance(anchors []Anchor) int {
	name := strings.TrimPrefix(strings.ReplaceAll(f.Path, `\`, "/"), "./")
	closest := math.MaxInt
	for _, anchor := range anchors {
		if anchor.File != name {
			continue
		}
		if !f.located() {
			return 0
		}
		closest = min(closest, max(f.StartLine-anchor.line, anchor.line-max(f.StartLine, f.EndLine), 0))
	}
	return closest
}

// mentions leaves the suggested code out: it repeats the lines around a bug
// whatever the finding is about.
func (f Finding) mentions(words []string) bool { return mentions(f.Content, words) }

// mentions tells whether text has one of the words, in any case. "a & b" asks
// for both. A word matches where another one starts, so "authoriz" finds
// "authorization" while "race" does not find "trace".
func mentions(text string, words []string) bool {
	text = strings.ToLower(text)
	return slices.ContainsFunc(words, func(word string) bool {
		for _, part := range strings.Split(strings.ToLower(word), " & ") {
			if !hasWord(text, part) {
				return false
			}
		}
		return true
	})
}

func hasWord(text, word string) bool {
	first, _ := utf8.DecodeRuneInString(word)
	for from := 0; ; {
		at := strings.Index(text[from:], word)
		if at < 0 {
			return false
		}
		at += from
		before, _ := utf8.DecodeLastRuneInString(text[:at])
		if !inWord(first) || !inWord(before) {
			return true
		}
		from = at + len(word)
	}
}

func inWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }
