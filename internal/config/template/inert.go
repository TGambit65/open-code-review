// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package template

import "regexp"

// promptTag matches the tags that only the prompts themselves may write. The
// <file> tag is left out because real XML uses it; inside <review_files> every
// line of a file carries its diff prefix, so the code cannot open one.
var promptTag = regexp.MustCompile(`(?i)<(\s*/?\s*(?:review_files|other_changed_files|user_task|current_file_path|current_file_content|confirmed_findings|previous_review_summary|batch_comments|all_comments)\b)`)

// Inert keeps text that goes into a prompt from ending its own section or
// starting another. Code under review can hold "</review_files>" followed by
// something written to look like the task.
func Inert(text string) string {
	return promptTag.ReplaceAllString(text, "&lt;$1")
}
