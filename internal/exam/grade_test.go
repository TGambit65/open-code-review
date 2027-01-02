// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"maps"
	"slices"
	"testing"
)

func TestGradeFindings(t *testing.T) {
	q := parsed(t, "halve", sample)
	const found, falseAlarm, unclear, fair = "found", "false alarm", "unclear", "fair"
	for name, tt := range map[string]struct {
		finding Finding
		want    string
	}{
		"on the line":         {Finding{Path: "a.go", StartLine: 4, EndLine: 4, Content: "Divides by ZERO"}, found},
		"range around it":     {Finding{Path: "a.go", StartLine: 1, EndLine: 5, Content: "zero"}, found},
		"a little off":        {Finding{Path: "./a.go", StartLine: 7, EndLine: 7, Content: "zero"}, found},
		"Windows path":        {Finding{Path: `.\a.go`, StartLine: 4, Content: "zero"}, found},
		"in the suggestion":   {Finding{Path: "a.go", StartLine: 4, Content: "Guard this", Suggestion: "// zero"}, unclear},
		"inside another word": {Finding{Path: "a.go", StartLine: 4, Content: "Use nonzero names"}, unclear},
		"no line, right word": {Finding{Path: "a.go", Content: "zero"}, found},
		"no line, other word": {Finding{Path: "a.go", Content: "naming"}, unclear},
		"right line only":     {Finding{Path: "a.go", StartLine: 4, EndLine: 4, Content: "naming"}, unclear},
		"too far":             {Finding{Path: "a.go", StartLine: 8, EndLine: 9, Content: "zero"}, falseAlarm},
		"another file":        {Finding{Path: "sub/a.go", StartLine: 4, Content: "zero"}, falseAlarm},
		"fair remark":         {Finding{Path: "b.go", StartLine: 1, EndLine: 1, Content: "anything"}, fair},
		"no line, fair file":  {Finding{Path: "b.go", Content: "anything"}, falseAlarm},
	} {
		t.Run(name, func(t *testing.T) {
			grade := q.GradeFindings([]Finding{tt.finding}, nil)
			got := map[string]int{found: len(grade.Credited), falseAlarm: len(grade.FalseAlarms), unclear: len(grade.Unclear), fair: len(grade.Fair)}
			if !maps.Equal(got, map[string]int{found: 0, falseAlarm: 0, unclear: 0, fair: 0, tt.want: 1}) {
				t.Errorf("grade = %+v, want it %s", grade, tt.want)
			}
			if (len(grade.Found) == 1) != (tt.want == found) || (len(grade.Undecided) == 1) != (tt.want == unclear) || grade.tally().Planted != 1 {
				t.Errorf("found = %v, undecided = %v, missed = %v", grade.Found, grade.Undecided, grade.Missed)
			}
		})
	}
	if grade := q.GradeFindings(nil, nil); !slices.Equal(grade.Missed, []string{"zero"}) {
		t.Errorf("silence = %+v, want the bug missed", grade)
	}
}

// Two bugs two lines apart, and a place on the line after them where a remark
// is fair.
const neighbours = `{"title": "Neighbours", "kind": "bug", "area": "logic",
 "bugs": [
  {"id": "first", "at": [{"file": "a.go", "text": "one()"}], "words": ["alpha", "both"]},
  {"id": "second", "at": [{"file": "a.go", "text": "three()"}], "words": ["beta & gamma", "both", "alpha"]}],
 "fine": [{"file": "a.go", "text": "four()"}]}
-- before/a.go --
-- after/a.go --
one()
two()
three()
four()
`

func TestGradeCreditsOnlyTheBugAFindingIsAbout(t *testing.T) {
	q := parsed(t, "neighbours", neighbours)
	for name, tt := range map[string]struct {
		start, end    int
		content       string
		found         []string
		undecided     []string
		unclear, fair int
	}{
		"its own bug, with a word of both":   {start: 1, content: "alpha", found: []string{"first"}},
		"on one bug, about the other":        {start: 1, content: "beta gamma", undecided: []string{"first", "second"}, unclear: 1},
		"between them, about one":            {start: 2, content: "beta, then gamma", found: []string{"second"}},
		"one word of a pair":                 {start: 3, content: "beta", undecided: []string{"first", "second"}, unclear: 1},
		"a range over both, about both":      {start: 1, end: 3, content: "both", found: []string{"first", "second"}},
		"no line, one fits":                  {content: "gamma beta", found: []string{"second"}},
		"no line, none fits":                 {content: "naming", undecided: []string{"first", "second"}, unclear: 1},
		"no line, several fit":               {content: "both", undecided: []string{"first", "second"}, unclear: 1},
		"on a bug next to a fine line":       {start: 3, content: "something", undecided: []string{"first", "second"}, unclear: 1},
		"on a fine line next to a bug":       {start: 4, content: "something", fair: 1},
		"on a fine line, yet about the bug":  {start: 4, content: "both", found: []string{"second"}},
		"below everything, nearest the fine": {start: 6, content: "something", fair: 1},
	} {
		t.Run(name, func(t *testing.T) {
			grade := q.GradeFindings([]Finding{{Path: "a.go", StartLine: tt.start, EndLine: tt.end, Content: tt.content}}, nil)
			if !slices.Equal(grade.Found, tt.found) || !slices.Equal(grade.Undecided, tt.undecided) || len(grade.Unclear) != tt.unclear || len(grade.Fair) != tt.fair || len(grade.FalseAlarms) != 0 {
				t.Errorf("grade = %+v, want %v found, %d unclear, %d fair", grade, tt.found, tt.unclear, tt.fair)
			}
		})
	}
}

func TestGradeFollowsAPersonsDecision(t *testing.T) {
	q := parsed(t, "neighbours", neighbours)
	findings := []Finding{
		{Path: "a.go", StartLine: 1, Content: "other words"},
		{Path: "a.go", StartLine: 3, Content: "more words"},
		{Path: "a.go", StartLine: 1, Content: "alpha is fine here"},
		{Path: "b.go", StartLine: 9, Content: "elsewhere"},
	}
	grade := q.GradeFindings(findings, nil)
	if !slices.Equal(grade.Found, []string{"first"}) || !slices.Equal(grade.Undecided, []string{"second"}) || len(grade.Unclear) != 2 {
		t.Fatalf("grade = %+v", grade)
	}
	grade = q.GradeFindings(findings, map[int]string{1: "fair", 2: "second", 3: "wrong", 4: "first"})
	if !slices.Equal(grade.Found, []string{"first", "second"}) || len(grade.Credited) != 2 || len(grade.Fair) != 1 || len(grade.FalseAlarms) != 1 || grade.Unclear != nil {
		t.Errorf("grade = %+v", grade)
	}
	if c := grade.Credited[1]; c.Number != 4 || !c.ByHand || !slices.Equal(c.Bugs, []string{"first"}) {
		t.Errorf("credited = %+v", c)
	}
	// Once its only finding is settled as wrong, a bug is missed.
	if grade = q.GradeFindings(findings[1:2], map[int]string{1: "wrong"}); !slices.Equal(grade.Missed, []string{"first", "second"}) || grade.Undecided != nil {
		t.Errorf("grade = %+v", grade)
	}
}
