// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package template

import (
	"regexp"
	"slices"
	"strings"
)

const (
	promptTags = `review_files|other_changed_files|user_task|current_file_path|current_file_content|confirmed_findings|previous_review_summary|batch_comments|all_comments`
	// diffTags only matter inside a diff: real XML uses them as well.
	diffTags = `file|rules`
)

// promptTag matches the tags that only the prompts themselves may write.
var (
	promptTag  = regexp.MustCompile(`(?i)<(\s*/?\s*(?:` + promptTags + `)\b)`)
	diffTag    = regexp.MustCompile(`(?i)<(\s*/?\s*(?:` + promptTags + `|` + diffTags + `)\b)`)
	escapedTag = regexp.MustCompile(`(?i)&lt;(\s*/?\s*(?:` + promptTags + `|` + diffTags + `)\b)`)
)

// Inert keeps text that goes into a prompt from ending its own section or
// starting another. Code under review can hold "</review_files>" followed by
// something written to look like the task.
func Inert(text string) string {
	return promptTag.ReplaceAllString(text, "&lt;$1")
}

// InertPath is Inert for the name of a file, which can hold a line break.
func InertPath(path string) string {
	return Inert(strings.NewReplacer("\n", " ", "\r", " ").Replace(path))
}

// InertDiff is Inert for one file's diff, which stands in a <file> tag. Every
// line of it carries a prefix that shows it as code, so a character that only
// looks like a line break is spelled out: it would start a line without one.
func InertDiff(diff string) string {
	return diffTag.ReplaceAllString(lineBreaks.Replace(diff), "&lt;$1")
}

var lineBreaks = strings.NewReplacer(
	"\r\n", "\r\n", "\r", `\r`, "\v", `\v`, "\f", `\f`, "\u0085", `\u0085`, "\u2028", `\u2028`, "\u2029", `\u2029`)

// Active undoes Inert in code the AI quoted, so the quote can be found in the
// file it comes from. An escape that a source itself holds stays.
func Active(code string, sources ...string) string {
	return escapedTag.ReplaceAllStringFunc(code, func(escaped string) string {
		if slices.ContainsFunc(sources, func(source string) bool { return strings.Contains(source, escaped) }) {
			return escaped
		}
		return "<" + strings.TrimPrefix(escaped, "&lt;")
	})
}
