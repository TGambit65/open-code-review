// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/alibaba/open-code-review/internal/agent"
	"github.com/alibaba/open-code-review/internal/filerecord"
	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/secretmask"
	"github.com/alibaba/open-code-review/internal/session"
)

// gapPathLimit keeps the terminal concise; JSON lists every file.
const gapPathLimit = 5

// fileRecordOf returns the account of every file, or nil if the run kept none.
func fileRecordOf(provider any) *filerecord.Record {
	if p, ok := provider.(interface{ FileRecord() *filerecord.Record }); ok {
		return p.FileRecord()
	}
	return nil
}

// coverageGap is the headline of a run that went well but left files out, and
// empty otherwise. Scripts read "Review complete" and "Looks good to me" as an
// all-clear, so neither may head such a run.
func coverageGap(files *filerecord.Record, manifest *session.RunManifest, findings int) string {
	if files == nil || files.Complete || manifest != nil && manifest.TerminalState != session.StateComplete {
		return ""
	}
	name, kind := "Review", "changed file(s)"
	if manifest == nil {
		name, kind = "Scan", "file(s)"
	}
	return fmt.Sprintf("%s finished: %d finding(s), but %d of %d %s were not fully reviewed.",
		name, findings, files.NotCovered(), files.Needed(), kind)
}

// outputFileRecordText says what happened to the files when not all of them
// were simply reviewed.
func outputFileRecordText(out io.Writer, files *filerecord.Record) {
	if files == nil || files.Reviewed == files.Total {
		return
	}
	fmt.Fprintf(out, "\nFiles: %s.\n", files.Counts())
	if gaps := files.Gaps(gapPathLimit); len(gaps) > 0 {
		fmt.Fprintln(out, "Not fully reviewed:")
		for _, gap := range gaps {
			fmt.Fprintf(out, "- %s\n", sanitizeTerminal(gap))
		}
	}
	if left := files.LeftOutFiles(gapPathLimit); left != "" {
		fmt.Fprintf(out, "Left out at your request: %s\n", sanitizeTerminal(left))
	}
}

// reportHiddenValues lets the person notice when ordinary code was taken for a
// credential, or when a credential they expected to be hidden was not.
func reportHiddenValues(client llm.LLMClient) {
	if hidden := secretmask.Hidden(client); hidden > 0 {
		fmt.Fprintf(os.Stderr, "[ocr] Hid %d value(s) that look like credentials from the AI.\n", hidden)
	}
}

// coverageWarnings carries the same facts in SARIF, which has no field for them.
func coverageWarnings(files *filerecord.Record) []agent.AgentWarning {
	if files == nil {
		return nil
	}
	var warnings []agent.AgentWarning
	for _, gap := range files.Gaps(gapPathLimit) {
		warnings = append(warnings, agent.AgentWarning{Type: "not_fully_reviewed", Message: sarifLiteralBraces.Replace("Not fully reviewed: " + gap)})
	}
	return warnings
}
