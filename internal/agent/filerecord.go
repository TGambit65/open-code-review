// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"slices"
	"strings"

	"github.com/alibaba/open-code-review/internal/config/template"
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/secretmask"
	"github.com/alibaba/open-code-review/internal/session"
)

// FileRecord accounts for every changed file, or returns nil when the run has
// no manifest to build it from.
func (a *Agent) FileRecord() *filerecord.Record {
	return filerecord.FromManifest(a.RunManifest(), a.hiddenLines)
}

// noteHiddenLines remembers where the AI is shown a placeholder for something
// that could also be code.
func (a *Agent) noteHiddenLines(diffs []model.Diff) {
	a.hiddenLines = map[string][]int{}
	for _, d := range diffs {
		if !dispatchable(d) {
			continue
		}
		at := secretmask.UnclearLines(a.args.LLMClient, pathAttribute.Replace(d.NewPath), template.InertDiff(d.Diff))
		if len(at) > 0 {
			a.hiddenLines[effectivePath(d)] = newLines(d.Diff, at)
		}
	}
}

// newLines turns places in a patch, counted from 0, into lines of the new file.
// A removed line gets the number of the line that took its place.
func newLines(patch string, at []int) []int {
	hunks := diff.HunkRanges(patch)
	var lines []int
	next := 1
	for i, line := range strings.Split(patch, "\n") {
		if strings.HasPrefix(line, "@@ ") && len(hunks) > 0 {
			next, hunks = hunks[0].NewStart, hunks[1:]
			continue
		}
		if slices.Contains(at, i) && !slices.Contains(lines, next) {
			lines = append(lines, next)
		}
		if line == "" || line[0] != '-' && line[0] != '\\' {
			next++
		}
	}
	return lines
}

// markUnfinished notes that the review of these files fell short, even if it
// left enough behind for them to count as completed.
func (a *Agent) markUnfinished(diffs []model.Diff, why session.Unfinished) {
	b := a.session.Manifest()
	if b == nil {
		return
	}
	for _, d := range diffs {
		if err := b.MarkUnfinished(a.manifestItemID(d), why); err != nil {
			a.recordWarning("manifest_error", d.NewPath, err.Error())
		}
	}
}

// keepProviderExclusions remembers the files that never reached selection. The
// text of each change is dropped, since these files can be very large.
func (a *Agent) keepProviderExclusions(set diff.DiffSet) {
	set.ForEachInOrder(func(d model.Diff, reason model.ExcludeReason) {
		if reason != model.ExcludeNone {
			a.providerExcluded = append(a.providerExcluded, fileDecision{Diff: model.Diff{OldPath: d.OldPath, NewPath: d.NewPath}, Reason: reason})
		}
	})
}
