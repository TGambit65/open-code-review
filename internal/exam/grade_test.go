// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"slices"
	"testing"
)

func TestGradeFindings(t *testing.T) {
	q := parsed(t, "halve", sample)
	for name, tt := range map[string]struct {
		finding                    Finding
		found, falseAlarm, unclear bool
	}{
		"on the line":         {finding: Finding{Path: "a.go", StartLine: 4, EndLine: 4, Content: "Divides by ZERO"}, found: true},
		"range around it":     {finding: Finding{Path: "a.go", StartLine: 1, EndLine: 5, Content: "zero"}, found: true},
		"a little off":        {finding: Finding{Path: "./a.go", StartLine: 7, EndLine: 7, Content: "zero"}, found: true},
		"Windows path":        {finding: Finding{Path: `.\a.go`, StartLine: 4, Content: "zero"}, found: true},
		"in the suggestion":   {finding: Finding{Path: "a.go", StartLine: 4, Content: "Guard this", Suggestion: "// zero"}, found: true},
		"no line, right word": {finding: Finding{Path: "a.go", Content: "zero"}, found: true},
		"no line, other word": {finding: Finding{Path: "a.go", Content: "naming"}, falseAlarm: true},
		"right line only":     {finding: Finding{Path: "a.go", StartLine: 4, EndLine: 4, Content: "naming"}, unclear: true},
		"too far":             {finding: Finding{Path: "a.go", StartLine: 8, EndLine: 9, Content: "zero"}, falseAlarm: true},
		"another file":        {finding: Finding{Path: "sub/a.go", StartLine: 4, Content: "zero"}, falseAlarm: true},
		"fair remark":         {finding: Finding{Path: "b.go", StartLine: 1, EndLine: 1, Content: "anything"}},
		"no line, fair file":  {finding: Finding{Path: "b.go", Content: "anything"}, falseAlarm: true},
	} {
		t.Run(name, func(t *testing.T) {
			grade := q.GradeFindings([]Finding{tt.finding})
			if got := slices.Equal(grade.Found, []string{"zero"}); got != tt.found || len(grade.Found)+len(grade.Missed) != 1 {
				t.Errorf("found = %v, missed = %v", grade.Found, grade.Missed)
			}
			if (len(grade.FalseAlarms) == 1) != tt.falseAlarm || (len(grade.Unclear) == 1) != tt.unclear {
				t.Errorf("false alarms = %v, unclear = %v", grade.FalseAlarms, grade.Unclear)
			}
		})
	}
	if grade := q.GradeFindings(nil); !slices.Equal(grade.Missed, []string{"zero"}) {
		t.Errorf("silence = %+v, want the bug missed", grade)
	}
}
