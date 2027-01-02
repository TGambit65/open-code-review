// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
)

type recordingProvider struct {
	mockResultProvider
	files *filerecord.Record
}

func (p *recordingProvider) FileRecord() *filerecord.Record { return p.files }

func emitted(t *testing.T, p *recordingProvider, comments []model.LlmComment, format string) string {
	t.Helper()
	return captureStdout(t, func() {
		if err := emitRunResult(context.Background(), p, comments, time.Now(), format, "developer", nil, nil, os.Stdout, nil); err != nil {
			t.Fatal(err)
		}
	})
}

// gappyReview completed, yet one file was cut short and another was left out.
func gappyReview() *recordingProvider {
	manifest := mockManifest(session.StateComplete)
	manifest.Coverage.Completed[1].Unfinished = session.UnfinishedCutShort
	manifest.Coverage.Excluded = []session.ExcludedItem{
		{ItemID: "c", Path: "pay_test.go", ExcludeReason: model.ExcludeDefaultPath},
		{ItemID: "d", Path: "gone.go", ExcludeReason: model.ExcludeDeleted},
	}
	return &recordingProvider{mockResultProvider: mockResultProvider{manifest: manifest}, files: filerecord.FromManifest(manifest, nil)}
}

func assertNoAllClear(t *testing.T, out string) {
	t.Helper()
	for _, allClear := range []string{"Review complete", "Looks good to me"} {
		if strings.Contains(out, allClear) {
			t.Errorf("output gives an all-clear (%q) for an unfinished review:\n%s", allClear, out)
		}
	}
}

func TestUnfinishedReviewSaysSo(t *testing.T) {
	headline := "Review finished: 0 finding(s), but 2 of 3 changed file(s) were not fully reviewed."
	t.Run("text", func(t *testing.T) {
		out := emitted(t, gappyReview(), nil, "text")
		assertNoAllClear(t, out)
		for _, want := range []string{
			headline,
			"Files: 1 reviewed, 1 partly reviewed, 1 not reviewed, 1 with nothing to review.",
			"- the review stopped before it finished: b.go",
			"- tests and similar files are skipped unless your rules include them: pay_test.go",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("text output lacks %q:\n%s", want, out)
			}
		}
	})
	t.Run("json", func(t *testing.T) {
		var out jsonOutput
		if err := json.Unmarshal([]byte(emitted(t, gappyReview(), nil, "json")), &out); err != nil {
			t.Fatal(err)
		}
		if out.Message != headline {
			t.Errorf("message = %q, want %q", out.Message, headline)
		}
		if out.Files == nil || out.Files.Complete || len(out.Files.Files) != 4 {
			t.Errorf("files = %+v, want all four and not complete", out.Files)
		}
	})
	t.Run("sarif", func(t *testing.T) {
		out := emitted(t, gappyReview(), nil, "sarif")
		for _, want := range []string{"Not fully reviewed: the review stopped before it finished: b.go", "pay_test.go"} {
			if !strings.Contains(out, want) {
				t.Errorf("SARIF lacks %q:\n%s", want, out)
			}
		}
	})
}

func TestFinishedReviewKeepsItsAllClear(t *testing.T) {
	manifest := mockManifest(session.StateComplete)
	p := &recordingProvider{mockResultProvider: mockResultProvider{manifest: manifest}, files: filerecord.FromManifest(manifest, nil)}
	out := emitted(t, p, nil, "text")
	if !strings.Contains(out, "Review complete") || strings.Contains(out, "Files:") {
		t.Errorf("output = %q, want the plain all-clear", out)
	}
	if out := emitted(t, p, nil, "sarif"); strings.Contains(out, "Not fully reviewed") {
		t.Errorf("SARIF reports a gap that isn't there:\n%s", out)
	}
}

func TestUnfinishedScanSaysSo(t *testing.T) {
	scan := func() *recordingProvider {
		return &recordingProvider{
			mockResultProvider: mockResultProvider{filesReviewed: 3},
			files: filerecord.New([]filerecord.File{
				filerecord.For("a.go", ""),
				filerecord.For("b.go", filerecord.ReasonLimitReached),
				filerecord.For("c.go", filerecord.ReasonNotStarted),
			}),
		}
	}
	finding := []model.LlmComment{{Path: "a.go", Content: "finding", StartLine: 1, EndLine: 1}}
	for name, tt := range map[string]struct {
		comments []model.LlmComment
		want     string
	}{
		"nothing found": {want: "Scan finished: 0 finding(s), but 2 of 3 file(s) were not fully reviewed."},
		"findings":      {comments: finding, want: "Scan finished: 1 finding(s), but 2 of 3 file(s) were not fully reviewed."},
	} {
		t.Run(name, func(t *testing.T) {
			var out jsonOutput
			if err := json.Unmarshal([]byte(emitted(t, scan(), tt.comments, "json")), &out); err != nil {
				t.Fatal(err)
			}
			if out.Message != tt.want {
				t.Errorf("message = %q, want %q", out.Message, tt.want)
			}
			if out.Summary == nil || out.Summary.FilesReviewed != 2 {
				t.Errorf("summary = %+v, want two files reviewed", out.Summary)
			}
			text := emitted(t, scan(), tt.comments, "text")
			assertNoAllClear(t, text)
			if !strings.Contains(text, "- the run stopped before reaching it: c.go") {
				t.Errorf("text output doesn't name the file it never reached:\n%s", text)
			}
		})
	}
}

func TestRunWithNothingToReviewListsWhatItLeftOut(t *testing.T) {
	p := &recordingProvider{files: filerecord.New([]filerecord.File{filerecord.Excluded("notes.md", model.ExcludeExtension)})}
	var out jsonOutput
	if err := json.Unmarshal([]byte(emitted(t, p, nil, "json")), &out); err != nil {
		t.Fatal(err)
	}
	if out.Status != "skipped" || out.Files == nil || out.Files.Missed != 1 {
		t.Errorf("output = %+v, want the skipped file listed", out)
	}
	if out := emitted(t, p, nil, "sarif"); !strings.Contains(out, "notes.md") {
		t.Errorf("SARIF doesn't name the skipped file:\n%s", out)
	}
}
