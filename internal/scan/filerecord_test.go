// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/secretmask"
	"github.com/alibaba/open-code-review/internal/session"
	"github.com/alibaba/open-code-review/internal/tool"
)

// perFileClient lets each file's review go its own way, chosen by the file's
// name. It serves one request at a time.
type perFileClient struct {
	comments *tool.CommentCollector
	calls    map[string]int
}

func (c *perFileClient) CompletionsWithCtx(_ context.Context, req llm.ChatRequest) (*llm.ChatResponse, error) {
	_, rest, _ := strings.Cut(req.Messages[1].ExtractText(), "path=")
	path, _, _ := strings.Cut(rest, "\n")
	c.calls[path]++
	content := ""
	message := llm.ResponseMessage{Content: &content}
	switch {
	case path == "broken.go":
		return nil, errors.New("provider down")
	case path == "slow.go":
		return nil, fmt.Errorf("waiting: %w", context.DeadlineExceeded)
	case path == "stalled.go":
		c.comments.Add(model.LlmComment{Path: path, Content: "finding"})
	case path == "stuck.go", path == "late.go" && c.calls[path] == 1:
	default:
		message.ToolCalls = []llm.ToolCall{{ID: "1", Type: "function", Function: llm.FunctionCall{Name: "task_done", Arguments: "{}"}}}
	}
	return &llm.ChatResponse{Choices: []llm.Choice{{Message: message}}, Usage: &llm.UsageInfo{PromptTokens: 10}}, nil
}

func TestFileRecordAccountsForEveryScannedFile(t *testing.T) {
	t.Setenv("OCR_HOME", t.TempDir())
	repo := initTestRepo(t)
	want := map[string]string{
		"good.go":         "reviewed ",
		"late.go":         "partly_reviewed limit_reached",
		"stalled.go":      "partly_reviewed cut_short",
		"stuck.go":        "missed budget",
		"broken.go":       "missed provider",
		"slow.go":         "missed timeout",
		"wordy.go":        "missed too_large",
		"tight.go":        "missed too_large",
		"vendor/lib/x.go": "missed provider_directory",
		"ignored.go":      "missed gitignore",
		"notes.md":        "missed unsupported_ext",
		"logo.go":         "missed binary",
	}
	for path := range want {
		writeFile(t, repo, path, []byte("package x\n"))
	}
	writeFile(t, repo, "logo.go", []byte("\x00\x01\x02"))
	writeFile(t, repo, "wordy.go", []byte(strings.Repeat("word ", 2000)))
	// Small enough to be selected, too large once the prompt is around it.
	writeFile(t, repo, "tight.go", []byte(strings.Repeat("word ", 790)))
	if err := os.Symlink("good.go", filepath.Join(repo, "link.go")); err != nil {
		t.Logf("no symlinks here: %v", err)
	} else {
		want["link.go"] = "not_needed not_a_regular_file"
	}
	gitCommit(t, repo, "files")
	writeFile(t, repo, ".gitignore", []byte("ignored.go\n"))
	want[".gitignore"] = "reviewed "
	add := exec.Command("git", "-C", repo, "add", ".gitignore")
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}

	comments := tool.NewCommentCollector()
	tpl := makeTemplateWithFullScan()
	tpl.MaxToolRequestTimes = 1
	a := NewAgent(Args{
		RepoDir:          repo,
		Template:         tpl,
		LLMClient:        &perFileClient{comments: comments, calls: map[string]int{}},
		CommentCollector: comments,
		Tools:            tool.NewRegistry(),
		MainToolDefs:     []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}},
		MaxConcurrency:   1,
		SkipPlan:         true,
		SkipDedup:        true,
		SkipSummary:      true,
	})
	if a.FileRecord() != nil {
		t.Error("a scan that hasn't listed its files has no record yet")
	}
	if _, err := a.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	if !slices.ContainsFunc(a.Warnings(), func(w llmloop.AgentWarning) bool {
		return w.File == "tight.go" && w.Type == "token_threshold_exceeded"
	}) {
		t.Error("tight.go was not selected, so this doesn't test what it means to")
	}
	record := a.FileRecord()
	got := map[string]string{}
	for _, file := range record.Files {
		got[file.Path] = string(file.State) + " " + file.Reason
	}
	for path, state := range want {
		if got[path] != state {
			t.Errorf("%s = %q, want %q", path, got[path], state)
		}
	}
	if len(got) != len(want) || record.Complete {
		t.Errorf("record = %+v, want %d files and an incomplete scan", record, len(want))
	}
}

// A resumed scan reuses the results of files whose review fell short, and must
// still say that it did, however often it is resumed.
func TestResumedScanStaysUnfinished(t *testing.T) {
	t.Setenv("OCR_HOME", t.TempDir())
	repo := initTestRepo(t)
	writeFile(t, repo, "good.go", []byte("package x\n"))
	writeFile(t, repo, "late.go", []byte("package x\n"))
	gitCommit(t, repo, "files")

	tpl := makeTemplateWithFullScan()
	tpl.MaxToolRequestTimes = 1
	var resume *session.ResumeState
	for run := range 3 {
		comments := tool.NewCommentCollector()
		client := &perFileClient{comments: comments, calls: map[string]int{}}
		a := NewAgent(Args{
			RepoDir: repo, Template: tpl, LLMClient: client, CommentCollector: comments, Tools: tool.NewRegistry(),
			MainToolDefs:   []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}},
			MaxConcurrency: 1, SkipPlan: true, SkipDedup: true, SkipSummary: true, Resume: resume,
		})
		if _, err := a.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		record := a.FileRecord()
		if record.Complete || record.Reviewed != 1 || record.Files[0].Path != "late.go" || record.Files[0].Reason != filerecord.ReasonLimitReached {
			t.Errorf("run %d: record = %+v, want late.go cut off at its limit", run, record)
		}
		if run > 0 && len(client.calls) != 0 {
			t.Errorf("run %d reviewed %v again", run, client.calls)
		}
		var err error
		if resume, err = session.LoadResumeState(repo, a.SessionID()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScanNamesLinesWithUnclearHiddenValues(t *testing.T) {
	t.Setenv("OCR_HOME", t.TempDir())
	repo := initTestRepo(t)
	writeFile(t, repo, "setup.sh", []byte("#!/bin/sh\nx='\nPASSWORD='b9c8;./other.sh;'x'\n"))
	writeFile(t, repo, "plain.sh", []byte("PASSWORD='Tr0ub4dor.3xyz'\n"))
	gitCommit(t, repo, "files")

	tpl := makeTemplateWithFullScan()
	var resume *session.ResumeState
	for run := range 2 {
		comments := tool.NewCommentCollector()
		client := &perFileClient{comments: comments, calls: map[string]int{}}
		a := NewAgent(Args{
			RepoDir: repo, Template: tpl, LLMClient: secretmask.Wrap(client), CommentCollector: comments, Tools: tool.NewRegistry(),
			MainToolDefs:   []llm.ToolDef{{Type: "function", Function: llm.FunctionDef{Name: "task_done"}}},
			MaxConcurrency: 1, SkipPlan: true, SkipDedup: true, SkipSummary: true, Resume: resume,
		})
		if _, err := a.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		record := a.FileRecord()
		if first := record.Files[0]; record.Complete || record.Reviewed != 1 || first.Path != "setup.sh" || !slices.Equal(first.Lines, []int{3}) {
			t.Errorf("run %d: record = %+v, want line 3 of setup.sh left to a person", run, record)
		}
		if run > 0 && len(client.calls) != 0 {
			t.Errorf("run %d reviewed %v again", run, client.calls)
		}
		var err error
		if resume, err = session.LoadResumeState(repo, a.SessionID()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFileRecordShowsFilesTheBudgetLeftOut(t *testing.T) {
	a := newAgentForTest(t, makeTemplateWithFullScan())
	items := []model.ScanItem{{Path: "first.go", Content: "package x\n", LineCount: 1}, {Path: "second.go", Content: "package x\n", LineCount: 1}}
	a.recordSelection(nil, []scanSelection{{item: items[0]}, {item: items[1]}})
	a.recordOutcome("first.go", true, 0, nil)

	record := a.FileRecord()
	if record.Complete || record.Reviewed != 1 || record.Files[0].Reason != filerecord.ReasonNotStarted {
		t.Errorf("record = %+v, want second.go not started", record)
	}
}

func TestRecordOutcomeNamesTheCause(t *testing.T) {
	for name, tt := range map[string]struct {
		stop   llmloop.MainLoopStop
		err    error
		reason string
	}{
		"cancelled":    {err: context.Canceled, reason: "cancelled"},
		"timed out":    {err: llm.ErrRequestTimeout, reason: "timeout"},
		"token budget": {stop: llmloop.StopTokenBudget, reason: "budget"},
		"no progress":  {stop: llmloop.StopEmptyRounds, reason: "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAgentForTest(t, makeTemplateWithFullScan())
			a.recordOutcome("a.go", false, tt.stop, tt.err)
			if got := a.FileRecord().Files[0]; got.State != filerecord.Missed || got.Reason != tt.reason {
				t.Errorf("file = %+v, want missed for %q", got, tt.reason)
			}
		})
	}
}
