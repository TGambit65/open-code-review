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
	Found  []string `json:"found,omitempty"`
	Missed []string `json:"missed,omitempty"`
	// Credited are the findings that count, each with the bug it is about.
	Credited []Credit `json:"credited,omitempty"`
	// FalseAlarms point somewhere with nothing wrong.
	FalseAlarms []Finding `json:"false_alarms,omitempty"`
	// Unclear findings point at a planted bug but use none of its words, or
	// point at no line and fit several bugs. They count neither for nor against
	// the reviewer.
	Unclear []Finding `json:"unclear,omitempty"`
	// Fair findings point at a place the question lists as fine to remark on.
	Fair []Finding `json:"fair,omitempty"`
}

// Credit is a finding and the planted bug it is about.
type Credit struct {
	Bug string `json:"bug"`
	Finding
}

// GradeFindings compares a reviewer's findings with the question's answer.
func (q *Question) GradeFindings(findings []Finding) Grade {
	var grade Grade
	found := make([]bool, len(q.Bugs))
	for _, finding := range findings {
		near, distance := q.nearest(finding)
		about := slices.DeleteFunc(slices.Clone(near), func(i int) bool { return !finding.mentions(q.Bugs[i].Words) })
		switch fine := finding.distance(q.Fine); {
		case len(about) == 1, len(about) > 1 && finding.located():
			for _, i := range about {
				found[i] = true
				grade.Credited = append(grade.Credited, Credit{q.Bugs[i].ID, finding})
			}
		case len(about) > 1:
			grade.Unclear = append(grade.Unclear, finding)
		case finding.located() && fine <= lineSlack && fine < distance:
			grade.Fair = append(grade.Fair, finding)
		case finding.located() && len(near) > 0:
			grade.Unclear = append(grade.Unclear, finding)
		default:
			grade.FalseAlarms = append(grade.FalseAlarms, finding)
		}
	}
	for i, bug := range q.Bugs {
		if found[i] {
			grade.Found = append(grade.Found, bug.ID)
		} else {
			grade.Missed = append(grade.Missed, bug.ID)
		}
	}
	return grade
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
