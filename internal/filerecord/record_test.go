// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package filerecord

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
)

// constantsOf reads the values of every constant of one type from a source
// file, so that a constant added later cannot go unnoticed here.
func constantsOf(t *testing.T, file, typeName string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	ast.Inspect(parsed, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		if name, ok := spec.Type.(*ast.Ident); !ok || name.Name != typeName {
			return true
		}
		for _, value := range spec.Values {
			literal, ok := value.(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s: a %s constant is not a plain string", file, typeName)
			}
			text, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			if text != "" {
				values = append(values, text)
			}
		}
		return true
	})
	if len(values) == 0 {
		t.Fatalf("%s: no %s constants found", file, typeName)
	}
	return values
}

func TestEveryReasonHasAMeaning(t *testing.T) {
	for _, reason := range constantsOf(t, "../model/preview.go", "ExcludeReason") {
		if known, ok := exclusions[model.ExcludeReason(reason)]; !ok || known.state == "" || known.detail == "" {
			t.Errorf("skip reason %q: say in exclusions whether the file was missed or needed no review, and why", reason)
		}
	}
	for _, class := range constantsOf(t, "../session/manifest.go", "FailureClass") {
		if failures[session.FailureClass(class)] == "" {
			t.Errorf("failure class %q has no wording in failures", class)
		}
	}
	for _, why := range constantsOf(t, "../session/manifest.go", "Unfinished") {
		if known := reasons[why]; known.state != PartlyReviewed || known.detail == "" {
			t.Errorf("unfinished reason %q must be partly reviewed and have wording in reasons", why)
		}
	}
}

func TestUnknownReasonsCountAsMissed(t *testing.T) {
	for _, file := range []File{Excluded("a", "brand_new"), Failed("a", "brand_new")} {
		if file.State != Missed || file.Detail == "" {
			t.Errorf("unknown reason recorded as %+v, want missed with an explanation", file)
		}
	}
}

func TestFromManifest(t *testing.T) {
	if FromManifest(nil, nil) != nil {
		t.Error("a run without a manifest has no record")
	}
	manifest := &session.RunManifest{Coverage: session.Coverage{
		Completed: []session.CoverageItem{{Path: "done.go"}, {Path: "short.go", Unfinished: session.UnfinishedCutShort}},
		Reused:    []session.CoverageItem{{Path: "earlier.go", OldPath: "old.go"}, {Path: "earlier_short.go", Unfinished: session.UnfinishedLimit}},
		Failed:    []session.CoverageItem{{Path: "failed.go", Classification: session.FailureTimeout, Reason: "internal wording"}},
		Waived:    []session.CoverageItem{{Path: "waived.go", Reason: "not ours"}},
		Excluded: []session.ExcludedItem{
			{Path: "README.md", ExcludeReason: model.ExcludeExtension},
			{Path: "gone.go", ExcludeReason: model.ExcludeDeleted},
			{Path: "ours.go", ExcludeReason: model.ExcludeUserRule},
		},
	}}
	record := FromManifest(manifest, nil)
	want := []File{
		{Path: "README.md", State: Missed, Reason: "unsupported_ext", Detail: "the AI doesn't read this kind of file"},
		{Path: "failed.go", State: Missed, Reason: "timeout", Detail: "the review ran out of time"},
		{Path: "earlier_short.go", State: PartlyReviewed, Reason: "limit_reached", Detail: "the review reached its limit and wrapped up early"},
		{Path: "short.go", State: PartlyReviewed, Reason: "cut_short", Detail: "the review stopped before it finished"},
		{Path: "ours.go", State: LeftOut, Reason: "user_exclude", Detail: "left out by your own rules"},
		{Path: "waived.go", State: LeftOut, Reason: "waived", Detail: "waived"},
		{Path: "gone.go", State: NotNeeded, Reason: "deleted", Detail: "deleted, so there is nothing left to read"},
		{Path: "done.go", State: Reviewed},
		{Path: "earlier.go", OldPath: "old.go", State: Reviewed, Reason: "reused", Detail: "covered by the earlier run that this one resumed"},
	}
	if !reflect.DeepEqual(record.Files, want) {
		t.Errorf("files = %+v\nwant %+v", record.Files, want)
	}
	if record.Complete || record.Total != 9 || record.Needed() != 6 || record.NotCovered() != 4 {
		t.Errorf("record = %+v", record)
	}
	if got, want := record.Counts(), "2 reviewed, 2 partly reviewed, 2 not reviewed, 2 left out at your request, 1 with nothing to review"; got != want {
		t.Errorf("Counts() = %q, want %q", got, want)
	}
	if got := record.LeftOutFiles(1); got != "ours.go and 1 more" {
		t.Errorf("LeftOutFiles(1) = %q", got)
	}
}

func TestCompleteNeedsEveryFileAndASoundRun(t *testing.T) {
	covered := &session.RunManifest{Coverage: session.Coverage{
		Completed: []session.CoverageItem{{Path: "a.go"}},
		Excluded:  []session.ExcludedItem{{Path: "b.go", ExcludeReason: model.ExcludeDeleted}},
	}}
	if record := FromManifest(covered, nil); !record.Complete {
		t.Errorf("record = %+v, want complete", record)
	}
	covered.RunFailure = &session.RunFailure{Classification: session.RunFailureInternal}
	if record := FromManifest(covered, nil); record.Complete {
		t.Error("a failed run cannot vouch for its own list")
	}
	if record := New([]File{{Path: "a.go", State: CodeOnly}}); !record.Complete || record.Counts() != "0 reviewed, 1 checked by code only" {
		t.Errorf("record = %+v, %q", record, record.Counts())
	}
	if record := New(nil); !record.Complete || record.Files == nil {
		t.Errorf("empty record = %+v, want an empty list", record)
	}
}

func TestGapsPutFailuresBeforeRules(t *testing.T) {
	files := []File{
		Excluded("a.md", model.ExcludeExtension), Excluded("b.md", model.ExcludeExtension), Excluded("c.md", model.ExcludeExtension),
		Excluded(".env", model.ExcludeSecret),
		Failed("x.go", session.FailureProvider), Failed("y.go", session.FailureProvider),
		For("z.go", ReasonCutShort),
		For("fine.go", ""),
	}
	want := []string{
		"the review stopped before it finished: z.go",
		"the AI service returned an error: x.go, y.go",
		"left out because its name says it holds secrets: .env",
		"the AI doesn't read this kind of file: a.md, b.md and 1 more",
	}
	if got := New(files).Gaps(2); !reflect.DeepEqual(got, want) {
		t.Errorf("Gaps = %q\nwant %q", got, want)
	}
}

func TestHiddenValuesKeepAFileUnfinished(t *testing.T) {
	const check = "a value hidden from the AI could also be code, so check it yourself"
	manifest := &session.RunManifest{Coverage: session.Coverage{
		Completed: []session.CoverageItem{{Path: "done.sh"}, {Path: "fine.sh"}, {Path: "short.sh", Unfinished: session.UnfinishedCutShort}},
		Reused:    []session.CoverageItem{{Path: "earlier.sh", OldPath: "old.sh"}},
		Failed:    []session.CoverageItem{{Path: "failed.sh", Classification: session.FailureTimeout}},
		Excluded:  []session.ExcludedItem{{Path: "gone.sh", ExcludeReason: model.ExcludeDeleted}},
	}}
	many := []int{1, 2, 3, 4, 5, 6, 7}
	record := FromManifest(manifest, map[string][]int{
		"done.sh": {12}, "short.sh": {3, 9}, "earlier.sh": many, "failed.sh": {1}, "gone.sh": {1},
	})
	want := []File{
		{Path: "failed.sh", State: Missed, Reason: "timeout", Detail: "the review ran out of time"},
		{Path: "done.sh", State: PartlyReviewed, Reason: "hidden_value", Detail: check + " (line 12)", Lines: []int{12}},
		{Path: "earlier.sh", OldPath: "old.sh", State: PartlyReviewed, Reason: "hidden_value", Detail: check + " (lines 1, 2, 3, 4, 5 and 2 more)", Lines: many},
		{Path: "short.sh", State: PartlyReviewed, Reason: "cut_short", Detail: "the review stopped before it finished; " + check + " (lines 3, 9)", Lines: []int{3, 9}},
		{Path: "gone.sh", State: NotNeeded, Reason: "deleted", Detail: "deleted, so there is nothing left to read"},
		{Path: "fine.sh", State: Reviewed},
	}
	if !reflect.DeepEqual(record.Files, want) || record.Complete {
		t.Errorf("record = %+v\nwant %+v", record, want)
	}
	gaps := []string{
		"the review ran out of time: failed.sh",
		"the review stopped before it finished: short.sh",
		check + ": done.sh (line 12), earlier.sh (lines 1, 2, 3, 4, 5 and 2 more) and 1 more",
	}
	if got := record.Gaps(2); !reflect.DeepEqual(got, gaps) {
		t.Errorf("Gaps = %q\nwant %q", got, gaps)
	}

	var tracker Tracker
	tracker.SetHidden("done.sh", []int{12})
	tracker.SetHidden("fine.sh", nil)
	for _, path := range []string{"done.sh", "fine.sh"} {
		tracker.Set(For(path, ""))
	}
	if got := tracker.Record(); !reflect.DeepEqual(got.Files, []File{want[1], want[5]}) || got.Complete {
		t.Errorf("tracked record = %+v", got)
	}
	if got := tracker.Unfinished("done.sh"); got != "" {
		t.Errorf("Unfinished = %q, want none: a resumed run finds the lines again", got)
	}
}

func TestTrackerKeepsTheLatestState(t *testing.T) {
	var tracker Tracker
	if tracker.Record() != nil {
		t.Error("an unused tracker has no record")
	}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			path := strconv.Itoa(i)
			tracker.Set(For(path, ReasonNotStarted))
			tracker.Set(For(path, ""))
		})
	}
	wg.Wait()
	if record := tracker.Record(); record.Reviewed != 50 || !record.Complete {
		t.Errorf("record = %+v, want 50 reviewed files", record)
	}
}
