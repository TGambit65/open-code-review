// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package agent

import (
	"github.com/alibaba/open-code-review/internal/diff"
	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/model"
	"github.com/alibaba/open-code-review/internal/session"
)

// FileRecord accounts for every changed file, or returns nil when the run has
// no manifest to build it from.
func (a *Agent) FileRecord() *filerecord.Record {
	return filerecord.FromManifest(a.RunManifest())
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
