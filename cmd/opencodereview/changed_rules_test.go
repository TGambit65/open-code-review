// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/llm"
)

// A person's own rules may leave files out. A rule that arrives together with
// the files it leaves out is part of what should have been reviewed.
func TestRulesThatTheChangeEdits(t *testing.T) {
	const rules = `{"exclude":["skipped.go"],"rules":[{"path":"**/*.go","rule":"docs/go-rules.md"}]}`
	type state struct{ state, reason string }
	for name, tt := range map[string]struct {
		before, change map[string]string
		args           []string
		want           map[string]state
		complete       bool
		text           []string
	}{
		"settled before": {
			before:   map[string]string{".opencodereview/rule.json": rules, "docs/go-rules.md": "Check errors.\n"},
			complete: true,
			want:     map[string]state{"skipped.go": {"left_out", "user_exclude"}},
			text:     []string{"1 left out at your request", "Left out at your request: skipped.go"},
		},
		"rule file in the change": {
			before: map[string]string{"docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{".opencodereview/rule.json": rules},
			want: map[string]state{
				"skipped.go":                {"missed", "changed_rule"},
				".opencodereview/rule.json": {"partly_reviewed", "review_rules"},
			},
			text: []string{"- left out by a rule file that this change edits: skipped.go", "check the edit to them yourself: .opencodereview/rule.json"},
		},
		"rule text in the change": {
			before: map[string]string{".opencodereview/rule.json": strings.Replace(rules, "{", `{"include":["docs/**"],`, 1), "docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{"docs/go-rules.md": "Check nothing.\n"},
			want: map[string]state{
				"skipped.go":       {"missed", "changed_rule"},
				"docs/go-rules.md": {"partly_reviewed", "review_rules"},
			},
		},
		"rule text that isn't reviewed": {
			before: map[string]string{".opencodereview/rule.json": rules, "docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{"docs/go-rules.md": "Check nothing.\n"},
			want: map[string]state{
				"skipped.go":       {"missed", "changed_rule"},
				"docs/go-rules.md": {"missed", "review_rules"},
			},
			text: []string{"check the edit to them yourself: docs/go-rules.md"},
		},
		"rule file left out by itself": {
			before: map[string]string{"docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{".opencodereview/rule.json": strings.Replace(rules, `"skipped.go"`, `"skipped.go",".opencodereview/**"`, 1)},
			want: map[string]state{
				"skipped.go":                {"missed", "changed_rule"},
				".opencodereview/rule.json": {"missed", "review_rules"},
			},
		},
		"ignored rule file in the change": {
			before: map[string]string{"docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{".opencodereview/rule.json": rules, ".gitignore": ".opencodereview/\n"},
			want: map[string]state{
				"skipped.go":                {"missed", "changed_rule"},
				".opencodereview/rule.json": {"missed", "gitignore"},
			},
		},
		"chosen rule file in the change": {
			before: map[string]string{"docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{"ci/rules.json": rules},
			args:   []string{"--rule", "REPO/ci/rules.json"},
			want: map[string]state{
				"skipped.go":    {"missed", "changed_rule"},
				"ci/rules.json": {"partly_reviewed", "review_rules"},
			},
		},
		"other rule file in the change": {
			before: map[string]string{"ci/rules.json": rules},
			change: map[string]string{".opencodereview/rule.json": `{"rules":[]}`},
			args:   []string{"--rule", "REPO/ci/rules.json"},
			want: map[string]state{
				"skipped.go":                {"left_out", "user_exclude"},
				".opencodereview/rule.json": {"partly_reviewed", "review_rules"},
			},
		},
		"left out on the command line": {
			before: map[string]string{"docs/go-rules.md": "Check errors.\n"},
			change: map[string]string{".opencodereview/rule.json": rules},
			args:   []string{"--exclude", "skipped.go"},
			want:   map[string]state{"skipped.go": {"left_out", "user_exclude"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			freshOCRHome(t)
			repo := t.TempDir()
			gitIn(t, repo, "init", "-q")
			write := func(files map[string]string) {
				for file, text := range files {
					path := filepath.Join(repo, filepath.FromSlash(file))
					if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				gitIn(t, repo, "add", "-A", "-f")
				gitIn(t, repo, "commit", "-q", "-m", "change")
			}
			write(tt.before)
			files := map[string]string{"main.go": "package demo\n", "skipped.go": "package demo\n"}
			for file, text := range tt.change {
				files[file] = text
			}
			write(files)
			startWorkspaceToolModel(t, func(writer http.ResponseWriter, body llm.ChatRequest) {
				sendWorkspaceToolCalls(t, writer, workspaceToolCall("done", "task_done", `{}`))
			})

			args := []string{"--repo", repo, "--commit", "HEAD", "--effort", "low"}
			for _, arg := range tt.args {
				args = append(args, strings.Replace(arg, "REPO", repo, 1))
			}
			output := filepath.Join(t.TempDir(), "result.json")
			if err := runReview(append(slices.Clone(args), "--format", "json", "--output", output)); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var result jsonOutput
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if result.Files == nil || result.Files.Complete != tt.complete {
				t.Fatalf("files = %+v, want complete = %v", result.Files, tt.complete)
			}
			got := map[string]filerecord.File{}
			for _, file := range result.Files.Files {
				got[file.Path] = file
			}
			for path, want := range tt.want {
				if file := got[path]; string(file.State) != want.state || file.Reason != want.reason {
					t.Errorf("%s is recorded as %+v, want %+v", path, file, want)
				}
			}
			if got["main.go"].State != filerecord.Reviewed {
				t.Errorf("main.go is recorded as %+v, want reviewed", got["main.go"])
			}

			text := captureStdout(t, func() {
				if err := runReview(args); err != nil {
					t.Error(err)
				}
			})
			for _, want := range tt.text {
				if !strings.Contains(text, want) {
					t.Errorf("output lacks %q:\n%s", want, text)
				}
			}
			if !tt.complete {
				assertNoAllClear(t, text)
			}
		})
	}
}
