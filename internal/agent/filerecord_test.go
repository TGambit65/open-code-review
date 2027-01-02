// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/secretmask"
	"github.com/alibaba/open-code-review/internal/session"
)

// scriptedClient answers the n-th request, counting from 1, with answer(n).
type scriptedClient struct {
	calls  int
	answer func(call int) (*llm.ChatResponse, error)
}

func (c *scriptedClient) CompletionsWithCtx(context.Context, llm.ChatRequest) (*llm.ChatResponse, error) {
	c.calls++
	return c.answer(c.calls)
}

func emptyResponse() *llm.ChatResponse {
	content := ""
	return &llm.ChatResponse{Choices: []llm.Choice{{Message: llm.ResponseMessage{Content: &content}}}, Usage: &llm.UsageInfo{PromptTokens: 10}}
}

func TestFileRecordShowsReviewsThatFellShort(t *testing.T) {
	change := model.Diff{OldPath: "a.go", NewPath: "a.go", Diff: "+x", Insertions: 1}
	finding := func(a *Agent, text string) {
		a.args.CommentCollector.Add(model.LlmComment{Path: "a.go", Content: text})
	}
	tests := []struct {
		name     string
		rounds   int
		requests int
		tokens   int
		budget   int64
		answer   func(a *Agent, call int) (*llm.ChatResponse, error)
		state    filerecord.State
		reason   string
	}{
		{
			name:   "finished",
			answer: func(*Agent, int) (*llm.ChatResponse, error) { return agentTaskDoneResponse(), nil },
			state:  filerecord.Reviewed,
		},
		{
			name: "stopped after leaving a comment",
			answer: func(a *Agent, call int) (*llm.ChatResponse, error) {
				if call == 1 {
					finding(a, "first")
				}
				return emptyResponse(), nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonCutShort,
		},
		{
			name:   "stopped with nothing to show",
			answer: func(*Agent, int) (*llm.ChatResponse, error) { return emptyResponse(), nil },
			state:  filerecord.Missed, reason: string(session.FailureBudget),
		},
		{
			name: "told to wrap up",
			answer: func(_ *Agent, call int) (*llm.ChatResponse, error) {
				if call == 1 {
					return emptyResponse(), nil
				}
				return agentTaskDoneResponse(), nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonLimitReached,
		},
		{
			name:   "second round failed",
			rounds: 2,
			answer: func(a *Agent, call int) (*llm.ChatResponse, error) {
				if call > 1 {
					return nil, errors.New("provider down")
				}
				finding(a, "first")
				return agentTaskDoneResponse(), nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonCutShort,
		},
		{
			name:   "no tokens left for the second round",
			rounds: 2,
			budget: 50_000,
			answer: func(a *Agent, _ int) (*llm.ChatResponse, error) {
				finding(a, "first")
				done := agentTaskDoneResponse()
				done.Usage = &llm.UsageInfo{PromptTokens: 60_000}
				return done, nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonCutShort,
		},
		{
			name:   "too many findings for another round",
			rounds: 2,
			answer: func(a *Agent, _ int) (*llm.ChatResponse, error) {
				for range confirmedCap {
					finding(a, "one of many")
				}
				return agentTaskDoneResponse(), nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonLimitReached,
		},
		{
			name:     "told to wrap up because the tokens ran out",
			requests: 5,
			budget:   50_000,
			answer: func(_ *Agent, call int) (*llm.ChatResponse, error) {
				if call > 1 {
					return agentTaskDoneResponse(), nil
				}
				costly := emptyResponse()
				costly.Usage = &llm.UsageInfo{PromptTokens: 60_000}
				return costly, nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonLimitReached,
		},
		{
			name:   "no room in the prompt for the second round",
			rounds: 2,
			tokens: 500,
			answer: func(a *Agent, call int) (*llm.ChatResponse, error) {
				if call > 1 {
					t.Error("the second round was sent all the same")
				}
				for range confirmedCap - 1 {
					finding(a, strings.Repeat("word ", 60))
				}
				return agentTaskDoneResponse(), nil
			},
			state: filerecord.PartlyReviewed, reason: filerecord.ReasonCutShort,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &scriptedClient{}
			a := newManifestFlowAgentWithClient(t, []model.Diff{change}, nil, client)
			client.answer = func(call int) (*llm.ChatResponse, error) { return tt.answer(a, call) }
			a.args.Template.MaxToolRequestTimes = max(tt.requests, 1)
			if tt.tokens > 0 {
				a.args.Template.MaxTokens = tt.tokens
				a.args.Template.MainTask.Messages = []template.ChatMessage{{Role: "user", Content: "Review {{diffs}} {{confirmed_comments}}"}}
			}
			a.args.Template.MaxReviewRounds = tt.rounds
			a.args.MaxTokensBudget = tt.budget
			a.runner = New(a.args).runner
			if a.FileRecord() != nil {
				t.Error("a run that hasn't ended has no record yet")
			}
			_, _ = a.dispatchSubtasks(context.Background())
			finishManifestFlow(t, a)

			record := a.FileRecord()
			if record == nil || len(record.Files) != 1 {
				t.Fatalf("record = %+v, want one file", record)
			}
			if got := record.Files[0]; got.State != tt.state || got.Reason != tt.reason {
				t.Errorf("file = %+v, want %s %q", got, tt.state, tt.reason)
			}
			if complete := tt.state == filerecord.Reviewed; record.Complete != complete {
				t.Errorf("complete = %v, want %v", record.Complete, complete)
			}
		})
	}
}

func TestFileRecordKeepsTheParentsGapOnResume(t *testing.T) {
	change := model.Diff{OldPath: "a.go", NewPath: "a.go", Diff: "+x", Insertions: 1}
	fingerprint := reviewItemFingerprint(session.ReviewModeRange, change)
	a := newManifestFlowAgent(t, []model.Diff{change}, &session.ResumeState{
		SessionID: "parent", ReviewMode: session.ReviewModeRange,
		Items: map[string]session.ResumeItem{fingerprint: {FilePath: "a.go", Fingerprint: fingerprint}},
	})
	seedParentManifest(t, a, fingerprint)
	a.args.Resume.Manifest.Coverage.Completed = []session.CoverageItem{{ItemID: fingerprint, Fingerprint: fingerprint, Unfinished: session.UnfinishedCutShort}}
	if _, err := a.dispatchSubtasks(context.Background()); err != nil {
		t.Fatal(err)
	}
	if manifest := finishManifestFlow(t, a); len(manifest.Coverage.Reused) != 1 {
		t.Fatalf("coverage = %+v, want the file reused", manifest.Coverage)
	}
	if got := a.FileRecord().Files[0]; got.State != filerecord.PartlyReviewed || got.Reason != filerecord.ReasonCutShort {
		t.Errorf("file = %+v, want it still partly reviewed", got)
	}
}

func TestFileRecordNamesLinesWithUnclearHiddenValues(t *testing.T) {
	changes := []model.Diff{
		{OldPath: "setup.sh", NewPath: "setup.sh", Insertions: 2, Deletions: 1, Diff: strings.Join([]string{
			"diff --git a/setup.sh b/setup.sh", "--- a/setup.sh", "+++ b/setup.sh",
			"@@ -1,2 +1,3 @@", " #!/bin/sh", "+x='", "+PASSWORD='b9c8;./other.sh;'x'", " done",
			"@@ -20,2 +21,2 @@ run", " start", "-PASSWORD='old7;./check.sh;'", "+PASSWORD='Tr0ub4dor.3xyz'",
			`\ No newline at end of file`, "",
		}, "\n")},
		{OldPath: "plain.sh", NewPath: "plain.sh", Diff: "@@ -1 +1 @@\n-old\n+PASSWORD='Tr0ub4dor.3xyz'\n", Insertions: 1, Deletions: 1},
	}
	done := &scriptedClient{answer: func(int) (*llm.ChatResponse, error) { return agentTaskDoneResponse(), nil }}
	resume := func(t *testing.T) *session.ResumeState {
		items := map[string]session.ResumeItem{}
		for _, d := range changes {
			fingerprint := reviewItemFingerprint(session.ReviewModeRange, d)
			items[fingerprint] = session.ResumeItem{FilePath: d.NewPath, Fingerprint: fingerprint}
		}
		return &session.ResumeState{SessionID: "parent", ReviewMode: session.ReviewModeRange, Items: items}
	}
	for name, tt := range map[string]struct {
		client llm.LLMClient
		resume *session.ResumeState
		lines  []int
	}{
		"reviewed":       {client: secretmask.Wrap(done), lines: []int{3, 22}},
		"reused":         {client: secretmask.Wrap(done), resume: resume(t), lines: []int{3, 22}},
		"nothing hidden": {client: done},
	} {
		t.Run(name, func(t *testing.T) {
			a := newManifestFlowAgentWithClient(t, changes, tt.resume, tt.client)
			a.args.MaxConcurrency = 1
			if tt.resume != nil {
				var all []string
				for fingerprint := range tt.resume.Items {
					all = append(all, fingerprint)
				}
				seedParentManifest(t, a, all...)
			}
			if _, err := a.dispatchSubtasks(t.Context()); err != nil {
				t.Fatal(err)
			}
			if manifest := finishManifestFlow(t, a); tt.resume != nil && len(manifest.Coverage.Reused) != len(changes) {
				t.Fatalf("coverage = %+v, want both files reused", manifest.Coverage)
			}
			for _, file := range a.FileRecord().Files {
				lines := tt.lines
				if file.Path == "plain.sh" {
					lines = nil
				}
				if !slices.Equal(file.Lines, lines) || (file.State == filerecord.PartlyReviewed) != (len(lines) > 0) {
					t.Errorf("file = %+v, want lines %v", file, lines)
				}
			}
		})
	}
}

func TestFileRecordListsFilesSelectionNeverSaw(t *testing.T) {
	dir := initPreviewRepo(t)
	for name, content := range map[string]string{
		".gitignore":      "ignored.go\n",
		"ignored.go":      "package main\n",
		"vendor/lib/x.go": "package lib\n",
		"main.go":         "package main\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	add := exec.Command("git", "add", "-Af")
	add.Dir = dir
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	workspace := capturedArgs(t, Args{RepoDir: dir})
	commit := exec.Command("git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "add")
	commit.Dir = dir
	if out, err := commit.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}

	for name, tt := range map[string]struct {
		args    Args
		ignored string
	}{
		// A staged file is under review even when an ignore rule matches it.
		"workspace": {args: workspace, ignored: "reviewed "},
		"commit":    {args: Args{RepoDir: dir, Commit: "HEAD"}, ignored: "missed gitignore"},
	} {
		t.Run(name, func(t *testing.T) {
			args := tt.args
			args.LLMClient = manifestFlowClient{}
			args.Model = "fake"
			args.Template = template.Template{MaxTokens: 100_000, MaxToolRequestTimes: 5, MainTask: template.LlmConversation{
				Messages: []template.ChatMessage{{Role: "user", Content: "Review {{diffs}}"}},
			}}
			args.MainToolDefs = []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}}
			a := New(args)
			if _, err := a.Run(context.Background()); err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, file := range a.FileRecord().Files {
				got[file.Path] = string(file.State) + " " + file.Reason
			}
			for path, want := range map[string]string{
				"main.go":         "reviewed ",
				"ignored.go":      tt.ignored,
				"vendor/lib/x.go": "missed provider_directory",
			} {
				if got[path] != want {
					t.Errorf("%s = %q, want %q (all: %v)", path, got[path], want, got)
				}
			}
			for _, decision := range a.providerExcluded {
				if decision.Diff.Diff != "" || decision.Diff.NewFileContent != "" {
					t.Errorf("%s keeps its contents in memory", decision.Diff.NewPath)
				}
			}
		})
	}
}
