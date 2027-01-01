// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"strings"
	"testing"
)

const (
	textCheck    = `{"kind":"required_text","message":"Add the header.","paths":["**/*.go"],"exclude":["vendor/**"],"required":["LICENSE"],"within_lines":2}`
	patternCheck = `{"kind":"pattern","message":"Avoid this.","paths":["**/*.go"]}`
)

func TestParseChecksRejectsMalformedChecks(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"loose file", map[string]string{"README.md": "x"}, "does not belong to a check"},
		{"bad id", map[string]string{"Bad_ID/check.json": textCheck}, "lowercase"},
		{"no definition", map[string]string{"a/rule.yaml": "x"}, "check.json is missing"},
		{"stray file", map[string]string{"a/check.json": textCheck, "a/notes.txt": "x"}, "unexpected file"},
		{"unknown field", map[string]string{"a/check.json": `{"kinds":"pattern"}`}, "unknown field"},
		{"trailing data", map[string]string{"a/check.json": textCheck + "{}"}, "after the JSON object"},
		{"no message", map[string]string{"a/check.json": `{"kind":"pattern","paths":["*"]}`}, "message is empty"},
		{"no paths", map[string]string{"a/check.json": `{"kind":"pattern","message":"m"}`}, "paths is empty"},
		{"bad glob", map[string]string{"a/check.json": `{"kind":"pattern","message":"m","paths":["[a"]}`}, "invalid path pattern"},
		{"unknown kind", map[string]string{"a/check.json": `{"kind":"x","message":"m","paths":["*"]}`}, "unknown kind"},
		{"pattern without rule", map[string]string{"a/check.json": patternCheck}, "needs rule.yaml"},
		{"pattern with text", map[string]string{"a/check.json": `{"kind":"pattern","message":"m","paths":["*"],"required":["x"]}`, "a/rule.yaml": "r"}, "do not apply"},
		{"rule with its own paths", map[string]string{"a/check.json": patternCheck, "a/rule.yaml": "rules:\n  - id: scoped\n    paths:\n      include: [\"src/**\"]\n"}, `rule "scoped" uses paths`},
		{"rule that is not YAML", map[string]string{"a/check.json": patternCheck, "a/rule.yaml": "rules: ["}, "rule.yaml:"},
		{"text with rule", map[string]string{"a/check.json": textCheck, "a/rule.yaml": "r"}, "does not apply"},
		{"text without required", map[string]string{"a/check.json": `{"kind":"required_text","message":"m","paths":["*"]}`}, "required is empty"},
		{"negative lines", map[string]string{"a/check.json": `{"kind":"required_text","message":"m","paths":["*"],"required":["x"],"within_lines":-1}`}, "negative"},
		{"bad expression", map[string]string{"a/check.json": `{"kind":"required_text","message":"m","paths":["*"],"required":["("]}`}, "required:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var files []file
			for name, content := range tt.files {
				files = append(files, file{name, []byte(content)})
			}
			_, err := parseChecks(files)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func parseOne(t *testing.T, definition, rule string) Check {
	t.Helper()
	files := []file{{"a/check.json", []byte(definition)}}
	if rule != "" {
		files = append(files, file{"a/rule.yaml", []byte(rule)})
	}
	checks, err := parseChecks(files)
	if err != nil {
		t.Fatal(err)
	}
	return checks[0]
}

func TestVersionFollowsTheDefinition(t *testing.T) {
	first := parseOne(t, patternCheck, "rules: [] # one").Version
	if again := parseOne(t, patternCheck, "rules: [] # one").Version; again != first {
		t.Errorf("version changed without an edit: %s, %s", first, again)
	}
	if edited := parseOne(t, patternCheck, "rules: [] # two").Version; edited == first {
		t.Error("version did not change with the rule")
	}
}

func TestCovers(t *testing.T) {
	check := parseOne(t, textCheck, "")
	for name, want := range map[string]bool{"a.go": true, "x/a.go": true, "vendor/a.go": false, "a.py": false} {
		if got := check.covers(name); got != want {
			t.Errorf("covers(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestMissingTextOnlyReadsTheFirstLines(t *testing.T) {
	check := parseOne(t, textCheck, "")
	for content, want := range map[string]bool{
		"":                       true,
		"LICENSE":                false,
		"#!/bin/sh\r\nLICENSE\n": false,
		"a\nb\nLICENSE\n":        true,
	} {
		if got := len(check.missingText([]byte(content))) > 0; got != want {
			t.Errorf("missingText(%q) found something missing: %v, want %v", content, got, want)
		}
	}
	check.WithinLines = 0
	if len(check.missingText([]byte("a\nb\nLICENSE\n"))) > 0 {
		t.Error("without within_lines the whole file counts")
	}
}
