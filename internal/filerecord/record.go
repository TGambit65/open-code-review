// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package filerecord accounts for every file of a run: what happened to it and
// why. A review that skipped files must not read like one that covered them.
package filerecord

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
)

// State is what a run did with one file.
type State string

const (
	// Reviewed files were read by the AI and their review ran to its end.
	Reviewed State = "reviewed"
	// PartlyReviewed files were read, but their review was cut short.
	PartlyReviewed State = "partly_reviewed"
	// CodeOnly files were examined by coded checks and by no AI.
	CodeOnly State = "code_only"
	// Missed files were examined by nothing.
	Missed State = "missed"
	// LeftOut files were kept out by the person who runs the review.
	LeftOut State = "left_out"
	// NotNeeded files have nothing to examine.
	NotNeeded State = "not_needed"
)

// Reasons that no selection rule gives. Selection reasons and failure classes
// keep the names they have in model.ExcludeReason and session.FailureClass.
const (
	ReasonReused       = "reused"
	ReasonCutShort     = string(session.UnfinishedCutShort)
	ReasonLimitReached = string(session.UnfinishedLimit)
	ReasonReviewRules  = string(session.UnfinishedRules)
	ReasonHiddenValue  = "hidden_value"
	ReasonNotStarted   = "not_started"
	ReasonWaived       = "waived"
	ReasonUnreadable   = "unreadable"
	ReasonNotRegular   = "not_a_regular_file"
)

// File is the record of one file.
type File struct {
	Path    string `json:"path"`
	OldPath string `json:"old_path,omitempty"`
	State   State  `json:"state"`
	// Reason is a stable name for programs.
	Reason string `json:"reason,omitempty"`
	// Detail says the same for a person.
	Detail string `json:"detail,omitempty"`
	// Lines are those with a value that was hidden from the AI and could also be
	// code, whatever the reason is.
	Lines []int `json:"lines,omitempty"`
}

// Record lists every file of a run.
type Record struct {
	// Complete is true when no file was missed or only partly reviewed.
	Complete       bool   `json:"complete"`
	Total          int    `json:"total"`
	Reviewed       int    `json:"reviewed"`
	PartlyReviewed int    `json:"partly_reviewed"`
	CodeOnly       int    `json:"code_only"`
	Missed         int    `json:"missed"`
	LeftOut        int    `json:"left_out"`
	NotNeeded      int    `json:"not_needed"`
	Files          []File `json:"files"`
}

type meaning struct {
	state  State
	detail string
}

const (
	followedRules = "the review follows these rules, so check the edit to them yourself"
	hiddenValue   = "a value hidden from the AI could also be code, so check it yourself"

	// namedLines keeps a file with many hidden values readable; Lines has all.
	namedLines = 5
)

var exclusions = map[model.ExcludeReason]meaning{
	model.ExcludeUserRule:          {LeftOut, "left out by your own rules"},
	model.ExcludeChangedRule:       {Missed, "left out by a rule file that this change edits"},
	model.ExcludeReviewRules:       {Missed, followedRules},
	model.ExcludeDeleted:           {NotNeeded, "deleted, so there is nothing left to read"},
	model.ExcludeEmpty:             {NotNeeded, "empty file"},
	model.ExcludeUnchanged:         {NotNeeded, "renamed or re-marked with no change inside"},
	model.ExcludeExtension:         {Missed, "the AI doesn't read this kind of file"},
	model.ExcludeDefaultPath:       {Missed, "tests and similar files are skipped unless your rules include them"},
	model.ExcludeSecret:            {Missed, "left out because its name says it holds secrets"},
	model.ExcludeProviderDirectory: {Missed, "in a folder for downloaded or generated code"},
	model.ExcludeGitignore:         {Missed, "listed in .gitignore"},
	model.ExcludeBinary:            {Missed, "not a text file"},
	model.ExcludeTooLarge:          {Missed, "too large to review"},
	model.ExcludeSnapshotSize:      {Missed, "too large to capture"},
}

var failures = map[session.FailureClass]string{
	session.FailureProvider:      "the AI service returned an error",
	session.FailureTimeout:       "the review ran out of time",
	session.FailureCancelled:     "the review was cancelled",
	session.FailureConfiguration: "the settings don't allow a review",
	session.FailureInput:         "the change couldn't be read",
	session.FailureBudget:        "a token or round limit was reached",
	session.FailurePanic:         "the review crashed",
	session.FailureUnknown:       "the review failed",
}

var reasons = map[string]meaning{
	ReasonReused:       {Reviewed, "covered by the earlier run that this one resumed"},
	ReasonCutShort:     {PartlyReviewed, "the review stopped before it finished"},
	ReasonLimitReached: {PartlyReviewed, "the review reached its limit and wrapped up early"},
	ReasonNotStarted:   {Missed, "the run stopped before reaching it"},
	ReasonReviewRules:  {PartlyReviewed, followedRules},
	ReasonHiddenValue:  {PartlyReviewed, hiddenValue},
	ReasonWaived:       {LeftOut, "waived"},
	ReasonUnreadable:   {Missed, "the file couldn't be read"},
	ReasonNotRegular:   {NotNeeded, "a link or submodule, not a file of its own"},
}

// Excluded records a file that selection left out.
func Excluded(path string, reason model.ExcludeReason) File {
	known, ok := exclusions[reason]
	if !ok {
		known = meaning{Missed, "left out of the review"}
	}
	return File{Path: path, State: known.state, Reason: string(reason), Detail: known.detail}
}

// Failed records a selected file whose review failed.
func Failed(path string, class session.FailureClass) File {
	detail, ok := failures[class]
	if !ok {
		class, detail = session.FailureUnknown, failures[session.FailureUnknown]
	}
	return File{Path: path, State: Missed, Reason: string(class), Detail: detail}
}

// For records a file under one of this package's own reasons. No reason means
// a finished review.
func For(path, reason string) File {
	if reason == "" {
		return File{Path: path, State: Reviewed}
	}
	known := reasons[reason]
	return File{Path: path, State: known.state, Reason: reason, Detail: known.detail}
}

// withHidden adds the lines where a value was hidden that could also be code.
// A file that was missed has to be read by a person anyway.
func (f File) withHidden(lines []int) File {
	if len(lines) == 0 || f.State != Reviewed && f.State != PartlyReviewed {
		return f
	}
	if f.State == Reviewed {
		f = File{Path: f.Path, OldPath: f.OldPath, State: PartlyReviewed, Reason: ReasonHiddenValue}
	} else {
		f.Detail += "; "
	}
	f.Lines = lines
	f.Detail += hiddenValue + " " + f.where()
	return f
}

func (f File) where() string {
	word := "lines"
	if len(f.Lines) == 1 {
		word = "line"
	}
	names := make([]string, len(f.Lines))
	for i, line := range f.Lines {
		names[i] = strconv.Itoa(line)
	}
	return fmt.Sprintf("(%s %s)", word, nameSome(names, namedLines))
}

// New counts and sorts files. What was not covered comes first.
func New(files []File) *Record {
	r := &Record{Total: len(files), Files: slices.Clone(files)}
	if r.Files == nil {
		r.Files = []File{}
	}
	for _, f := range files {
		switch f.State {
		case Reviewed:
			r.Reviewed++
		case PartlyReviewed:
			r.PartlyReviewed++
		case CodeOnly:
			r.CodeOnly++
		case LeftOut:
			r.LeftOut++
		case NotNeeded:
			r.NotNeeded++
		default:
			r.Missed++
		}
	}
	r.Complete = r.NotCovered() == 0
	slices.SortStableFunc(r.Files, func(a, b File) int {
		return cmp.Or(cmp.Compare(rank(a.State), rank(b.State)), strings.Compare(a.Path, b.Path))
	})
	return r
}

func rank(s State) int {
	return slices.Index([]State{Missed, PartlyReviewed, CodeOnly, LeftOut, NotNeeded, Reviewed}, s)
}

// NotCovered counts the files whose review is missing or unfinished.
func (r *Record) NotCovered() int { return r.Missed + r.PartlyReviewed }

// FromManifest builds the record of a diff review. hidden holds, by path, the
// lines where a value was hidden from the AI that could also be code.
func FromManifest(m *session.RunManifest, hidden map[string][]int) *Record {
	if m == nil {
		return nil
	}
	var files []File
	add := func(f File, oldPath string) {
		f.OldPath = oldPath
		files = append(files, f.withHidden(hidden[f.Path]))
	}
	for _, item := range m.Coverage.Completed {
		add(For(item.Path, string(item.Unfinished)), item.OldPath)
	}
	for _, item := range m.Coverage.Reused {
		add(For(item.Path, cmp.Or(string(item.Unfinished), ReasonReused)), item.OldPath)
	}
	for _, item := range m.Coverage.Failed {
		add(Failed(item.Path, item.Classification), item.OldPath)
	}
	for _, item := range m.Coverage.Waived {
		add(For(item.Path, ReasonWaived), item.OldPath)
	}
	for _, item := range m.Coverage.Excluded {
		add(Excluded(item.Path, item.ExcludeReason), item.OldPath)
	}
	r := New(files)
	// A run that failed as a whole may not have listed every file.
	r.Complete = r.Complete && m.RunFailure == nil
	return r
}

// Needed counts the files that should have been reviewed.
func (r *Record) Needed() int { return r.Total - r.LeftOut - r.NotNeeded }

// Counts is the one-line summary.
func (r *Record) Counts() string {
	parts := []string{fmt.Sprintf("%d reviewed", r.Reviewed)}
	for _, part := range []struct {
		count int
		label string
	}{
		{r.PartlyReviewed, "partly reviewed"},
		{r.CodeOnly, "checked by code only"},
		{r.Missed, "not reviewed"},
		{r.LeftOut, "left out at your request"},
		{r.NotNeeded, "with nothing to review"},
	} {
		if part.count > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", part.count, part.label))
		}
	}
	return strings.Join(parts, ", ")
}

// LeftOutFiles names at most limit of the files that were left out on request.
func (r *Record) LeftOutFiles(limit int) string {
	var paths []string
	for _, f := range r.Files {
		if f.State == LeftOut {
			paths = append(paths, f.Path)
		}
	}
	return nameSome(paths, limit)
}

func nameSome(paths []string, limit int) string {
	shown := paths[:min(limit, len(paths))]
	names := strings.Join(shown, ", ")
	if more := len(paths) - len(shown); more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	return names
}

// Gaps explains the files that were not covered, one line per reason, naming
// at most limit files in each. Reviews that went wrong come before files that a
// rule leaves out every time.
func (r *Record) Gaps(limit int) []string {
	type group struct {
		detail string
		byRule int
		paths  []string
	}
	var groups []*group
	add := func(detail, path string, byRule int) {
		at := slices.IndexFunc(groups, func(g *group) bool { return g.detail == detail })
		if at < 0 {
			at = len(groups)
			groups = append(groups, &group{detail: detail, byRule: byRule})
		}
		groups[at].paths = append(groups[at].paths, path)
	}
	for _, f := range r.Files {
		if f.State != Missed && f.State != PartlyReviewed {
			continue
		}
		detail := f.Detail
		if len(f.Lines) > 0 {
			add(hiddenValue, f.Path+" "+f.where(), 0)
			if f.Reason == ReasonHiddenValue {
				continue
			}
			detail = reasons[f.Reason].detail
		}
		byRule := 0
		if model.ExcludeReason(f.Reason).IsExclusion() {
			byRule = 1
		}
		add(detail, f.Path, byRule)
	}
	slices.SortStableFunc(groups, func(a, b *group) int {
		return cmp.Or(cmp.Compare(a.byRule, b.byRule), cmp.Compare(len(a.paths), len(b.paths)))
	})
	lines := make([]string, 0, len(groups))
	for _, g := range groups {
		lines = append(lines, fmt.Sprintf("%s: %s", g.detail, nameSome(g.paths, limit)))
	}
	return lines
}

// Tracker collects records while a run is going. It is safe for concurrent use.
type Tracker struct {
	mu     sync.Mutex
	files  map[string]File
	hidden map[string][]int
}

// SetHidden records the lines of path where a value was hidden from the AI that
// could also be code.
func (t *Tracker) SetHidden(path string, lines []int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hidden == nil {
		t.hidden = map[string][]int{}
	}
	t.hidden[path] = lines
}

// Set records f, replacing what was known about its path.
func (t *Tracker) Set(f File) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.files == nil {
		t.files = map[string]File{}
	}
	t.files[f.Path] = f
}

// Unfinished says why the review of path fell short, or nothing if it didn't.
func (t *Tracker) Unfinished(path string) session.Unfinished {
	t.mu.Lock()
	defer t.mu.Unlock()
	if f := t.files[path]; f.State == PartlyReviewed {
		return session.Unfinished(f.Reason)
	}
	return ""
}

// Record returns the record so far, or nil when nothing was tracked.
func (t *Tracker) Record() *Record {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.files == nil {
		return nil
	}
	files := make([]File, 0, len(t.files))
	for _, f := range t.files {
		files = append(files, f.withHidden(t.hidden[f.Path]))
	}
	return New(files)
}
