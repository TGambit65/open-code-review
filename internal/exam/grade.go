// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"slices"
	"strings"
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

// Grade is the outcome of one question.
type Grade struct {
	Found  []string `json:"found,omitempty"`
	Missed []string `json:"missed,omitempty"`
	// FalseAlarms point somewhere with nothing wrong.
	FalseAlarms []Finding `json:"false_alarms,omitempty"`
	// Unclear findings point at a planted bug but use none of its words. They
	// count neither for nor against the reviewer.
	Unclear []Finding `json:"unclear,omitempty"`
}

// GradeFindings compares a reviewer's findings with the question's answer.
func (q *Question) GradeFindings(findings []Finding) Grade {
	var grade Grade
	found := make([]bool, len(q.Bugs))
	for _, finding := range findings {
		about, near := false, false
		for i, bug := range q.Bugs {
			if !finding.at(bug.At) {
				continue
			}
			if finding.mentions(bug.Words) {
				found[i], about = true, true
			} else {
				// A finding with no line fits every bug in its file, which says
				// nothing unless the words fit too.
				near = near || finding.located()
			}
		}
		switch {
		case about, finding.located() && finding.at(q.Fine):
		case near:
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

func (f Finding) located() bool { return f.StartLine > 0 }

func (f Finding) at(anchors []Anchor) bool {
	name := strings.TrimPrefix(strings.ReplaceAll(f.Path, `\`, "/"), "./")
	return slices.ContainsFunc(anchors, func(anchor Anchor) bool {
		if anchor.File != name {
			return false
		}
		return !f.located() || f.StartLine-lineSlack <= anchor.line && anchor.line <= max(f.StartLine, f.EndLine)+lineSlack
	})
}

func (f Finding) mentions(words []string) bool {
	text := strings.ToLower(f.Content + "\n" + f.Suggestion)
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, strings.ToLower(word)) })
}
