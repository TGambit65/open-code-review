// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"slices"
	"strings"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/llmloop"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/reviewplan"
)

// fileDecision is one changed file's pre-dispatch outcome: the diff, the
// reason it was excluded (ExcludeNone when it is selected for review), and the
// raw diff's token count when the size gate actually counted it.
type fileDecision struct {
	Diff       model.Diff
	Reason     ExcludeReason
	DiffTokens int
}

// selected reports whether the file enters the review's selected set — the
// same set registerCoverage seals and preview reports as will_review.
func (d fileDecision) selected() bool { return d.Reason == ExcludeNone }

// retained reports whether the file stays in the agent's working diff set.
// Deletions and unchanged files are retained although they are never
// dispatched: they carry no new content to review but still belong to the
// change-file list the prompts show, so a reviewer of another file still sees
// that this one moved or went away.
func (d fileDecision) retained() bool {
	return d.Reason == ExcludeNone || d.Reason == ExcludeDeleted || d.Reason == ExcludeUnchanged
}

// dispatchable reports whether a retained diff has new content to review.
// Every step after selection that sends files to the model or counts them as
// reviewed uses this, so a deleted or unchanged file can stay in the prompt
// context without being dispatched, registered for coverage or resumed.
func dispatchable(d model.Diff) bool {
	return !d.IsDeleted && !diff.IsHeaderOnly(d.Diff)
}

// unread holds the reasons that say nothing about a file the review follows.
var unread = []ExcludeReason{ExcludeUserRule, ExcludeExtension, ExcludeDefaultPath}

// selectFiles returns one decision per diff in input order. Keep selection
// pure so preview and review agree before dispatch. Budget exhaustion,
// resume reuse and provider failures are execution outcomes.
func (a *Agent) selectFiles(diffs []model.Diff) []fileDecision {
	limit := llmloop.PromptTokenLimit(a.args.Template.MaxTokens)
	rulesChanged := false
	if filter := a.args.FileFilter; filter != nil {
		rulesChanged = slices.ContainsFunc(diffs, func(d model.Diff) bool { return changesOneOf(filter.RepositoryFiles, d) }) ||
			slices.ContainsFunc(a.providerExcluded, func(f fileDecision) bool { return changesOneOf(filter.RepositoryFiles, f.Diff) })
	}
	decisions := make([]fileDecision, 0, len(diffs))
	for _, d := range diffs {
		dec := fileDecision{Diff: d, Reason: a.whyExcluded(d)}
		switch {
		case slices.Contains(unread, dec.Reason) && !d.IsDeleted && !diff.IsHeaderOnly(d.Diff) && a.isRuleFile(d):
			dec.Reason = model.ExcludeReviewRules
		case dec.Reason == ExcludeUserRule && rulesChanged && !d.IsDeleted && a.args.FileFilter.ExcludedByRepository(effectivePath(d)):
			dec.Reason = model.ExcludeChangedRule
		case dec.Reason != ExcludeNone:
		case d.IsDeleted:
			dec.Reason = ExcludeDeleted
		case diff.IsHeaderOnly(d.Diff):
			dec.Reason = ExcludeUnchanged
		default:
			dec.DiffTokens, dec.Reason = reviewplan.SizeGate(a.tokenCounts, d.Diff, limit)
		}
		decisions = append(decisions, dec)
	}
	return decisions
}

// isRuleFile reports whether d changes a file that this review takes its own
// rules from.
func (a *Agent) isRuleFile(d model.Diff) bool {
	source, ok := a.args.SystemRule.(interface{ RepositoryFiles() []string })
	return ok && changesOneOf(source.RepositoryFiles(), d)
}

func changesOneOf(files []string, d model.Diff) bool {
	return slices.ContainsFunc(files, func(file string) bool {
		// Some file systems find a file under any spelling of its name.
		return strings.EqualFold(file, d.NewPath) || strings.EqualFold(file, d.OldPath)
	})
}

// whyExcluded applies the static gates — binary, the built-in secret paths,
// user exclude/include, then the extension allowlist and default-path patterns
// — and returns the specific reason a file is excluded, or ExcludeNone when it
// survives all of them. It answers only what the path and the diff header say;
// the size gate lives in selectFiles because it needs the resolved token limit.
func (a *Agent) whyExcluded(d model.Diff) ExcludeReason {
	if snapshot := a.args.WorkspaceSnapshot; snapshot != nil && snapshot.Omitted[d.NewPath] {
		return model.ExcludeSnapshotSize
	}
	return a.staticExclusion(d)
}

func (a *Agent) staticExclusion(d model.Diff) ExcludeReason {
	if d.IsBinary {
		return ExcludeBinary
	}

	path := effectivePath(d)
	f := a.args.FileFilter

	// Ahead of both user rules: no include glob can admit a credential path,
	// and no user exclude can claim it under a different reason.
	if allowedext.IsSecretPath(d.OldPath) || allowedext.IsSecretPath(d.NewPath) {
		return ExcludeSecret
	}

	if f != nil && f.IsUserExcluded(path) {
		return ExcludeUserRule
	}

	if f != nil && f.HasInclude() && f.IsUserIncluded(path) {
		return ExcludeNone
	}

	ext := a.extFromPath(path)
	if ext != "" && !allowedext.IsAllowedExt(ext) {
		return ExcludeExtension
	}

	if allowedext.IsExcludedPath(path) {
		return ExcludeDefaultPath
	}

	return ExcludeNone
}

// selectionCounts is the run-level rollup of one selection pass.
type selectionCounts struct {
	Selected    int // files that enter the selected set
	TooLarge    int // files dropped by the per-file diff-size ceiling
	NotCaptured int
	Unchanged   int // files without a hunk to review
}

// summarizeSelection returns the diffs the run keeps working with, plus the
// counts Run reports.
func summarizeSelection(decisions []fileDecision) ([]model.Diff, selectionCounts) {
	var counts selectionCounts
	kept := make([]model.Diff, 0, len(decisions))
	for _, dec := range decisions {
		if dec.retained() {
			kept = append(kept, dec.Diff)
		}
		switch {
		case dec.selected():
			counts.Selected++
		case dec.Reason == ExcludeTooLarge:
			counts.TooLarge++
		case dec.Reason == model.ExcludeSnapshotSize:
			counts.NotCaptured++
		case dec.Reason == ExcludeUnchanged:
			counts.Unchanged++
		}
	}
	return kept, counts
}
