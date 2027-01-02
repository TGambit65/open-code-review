// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"regexp"
	"slices"
	"strings"
)

var (
	nameToken = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:[.-][A-Za-z0-9_$]+)*`)

	// header lines name the file that the following lines come from. Every line
	// of a file carries a diff prefix or a line number, so none can pass for one.
	header = regexp.MustCompile(`^(?:<file path="([^"]+)">|==== FILE: (.+) ====|File: (.+?)(?: \(Total lines: \d+\))?|<current_file_path>\s*(.+?)\s*</current_file_path>)\r?$`)

	// beforeQuote is what can stand between a name and its quoted value:
	// name = "value", "name": "value", const name: string = 'value',
	// name("value"), getenv('NAME', 'value'), process.env.NAME || "value".
	// Group 1 is the quote that closes the name, 2 the operator, 3 the
	// backslashes and 4 the quote that open the value.
	beforeQuote = regexp.MustCompile(`^(\\*["'` + "`" + `])?[\])]*(?:\[\d*\])?` +
		`((?:\s*\??:\s*|\s+)[A-Za-z][\w<>\[\]|*.? ]{0,40}?\s*=\s*|\s*(?::=|=>|[!=]==?|=|:-|:|\(|,|\|\||\?\?|\?:)\s*|\s+or\s+|\s+)` +
		`(?:[A-Za-z$@]{1,2})?(\\*)(["'` + "`" + `])`)

	// beforeBare is the same for a value without quotes.
	beforeBare = regexp.MustCompile(`^(:-|\s*(?::=|=|:)\s*|\s+)`)

	// namedValue finds a name given as a value, as Kubernetes and .NET write it:
	// name: DB_PASSWORD, key="DbPassword".
	namedValue = regexp.MustCompile(`(?i)\b(?:name|key)\\*["']?\s*[:=]\s*\\*["']?([A-Za-z_$][\w$.-]*)`)
	valueOf    = regexp.MustCompile(`(?i)\bvalue\\*["']?\s*[:=]\s*(\\*)(["']?)`)

	linePrefix = regexp.MustCompile(`^(?:\d+\|)?[+\- ]?[ \t]*(?:-[ \t]+)?(?:(?i:export|env|arg|set|setx)[ \t]+)?(?://\S*:)?$`)
)

// maskAssignments hides values that the name next to them gives away.
func (m *Masker) maskAssignments(text string, kind filetype) string {
	var out strings.Builder
	out.Grow(len(text))
	var pending *name
	for line := range strings.SplitAfterSeq(text, "\n") {
		if found := header.FindStringSubmatch(strings.TrimSuffix(line, "\n")); found != nil {
			kind = filetypeOf(slices.MaxFunc(found[1:], func(a, b string) int { return len(a) - len(b) }))
		}
		if pending == nil && !mentionsCredential(line) {
			out.WriteString(line)
			continue
		}
		line, pending = m.maskNamedValue(line, pending, kind)
		out.WriteString(m.maskLine(line, kind))
	}
	return out.String()
}

func mentionsCredential(line string) bool {
	lower := strings.ToLower(line)
	return slices.ContainsFunc(credentialWords, func(word string) bool { return strings.Contains(lower, word) })
}

// maskNamedValue handles a credential's name and value kept as two fields, on
// one line or on two. It returns the name when its value has yet to come.
func (m *Masker) maskNamedValue(line string, pending *name, kind filetype) (string, *name) {
	from := 0
	if at := namedValue.FindStringSubmatchIndex(line); at != nil {
		pending = nil
		if n, ok := parseName(line[at[2]:at[3]]); ok && !n.weak {
			pending, from = &n, at[3]
		}
	}
	if pending == nil {
		return line, nil
	}
	at := valueOf.FindStringSubmatchIndex(line[from:])
	if at == nil {
		if from == 0 {
			return line, nil
		}
		return line, pending
	}
	start := from + at[1]
	end := start
	if at[4] < at[5] {
		end = closingQuote(line, start, line[from+at[2]:from+at[3]], line[from+at[4]])
	} else if kind == yaml {
		end = settingEnd(line, start)
	}
	if end <= start || !pending.holds(line[start:end], setting) {
		return line, nil
	}
	return line[:start] + m.hideNamed(pending.kind, line[start:end]) + line[end:], nil
}

func (m *Masker) maskLine(line string, kind filetype) string {
	var out strings.Builder
	done := 0
	for from := 0; from < len(line); {
		at := nameToken.FindStringIndex(line[from:])
		if at == nil {
			break
		}
		start, end := from+at[0], from+at[1]
		from = end
		if escapedBefore(line, start+1) {
			start++
		}
		n, ok := parseName(line[start:end])
		if !ok {
			continue
		}
		valueStart, valueEnd, in := findValue(line, start, end, n, kind)
		if valueEnd <= valueStart {
			continue
		}
		if value := line[valueStart:valueEnd]; len(value) <= maxValueLen && n.holds(value, in) {
			out.WriteString(line[done:valueStart])
			out.WriteString(m.hideNamed(n.kind, value))
			done, from = valueEnd, valueEnd
		}
	}
	if done == 0 {
		return line
	}
	out.WriteString(line[done:])
	return out.String()
}

// findValue returns where the value of the name at line[start:end] stands.
func findValue(line string, start, end int, n name, kind filetype) (int, int, values) {
	rest := line[end:]
	in := literal
	if kind != source || n.allCaps && strings.HasPrefix(rest, "=") {
		in = setting
	}
	flag := strings.HasSuffix(line[:start], "--")
	if at := beforeQuote.FindStringSubmatchIndex(rest); at != nil {
		operator := strings.TrimSpace(rest[at[4]:at[5]])
		quotedName := at[2] >= 0
		switch {
		case !quotedName && openString(line[:start], len(rest[at[6]:at[7]]), rest[at[8]]):
			// In "?password=" + x, that quote ends the string with the name.
			return 0, 0, in
		case operator == "(" && n.verb, operator == "," && !firstArgument(line, start, quotedName):
			return 0, 0, in
		case operator == "" && !quotedName && !flag && !n.allCaps && kind == source:
		case operator == "" && quotedName:
		default:
			from := end + at[1]
			return from, closingQuote(line, from, rest[at[6]:at[7]], rest[at[8]]), in
		}
	}

	if start > 0 && line[start-1] == '<' && strings.HasPrefix(rest, ">") {
		if value, _, closed := strings.Cut(rest[1:], "<"); closed && (kind == markup || !strings.ContainsAny(value, "(){}")) {
			return end + 1, end + 1 + len(value), in
		}
		return 0, 0, in
	}

	at := beforeBare.FindStringIndex(rest)
	if at == nil {
		return 0, 0, in
	}
	operator := strings.TrimSpace(rest[:at[1]])
	tight := len(operator) == at[1]
	from := end + at[1]
	atLineStart := linePrefix.MatchString(line[:start])
	switch {
	case operator == "":
		if !flag {
			return 0, 0, in
		}
		return from, bareEnd(line, from), literal
	case strings.HasSuffix(line[:start], "${"):
		return from, from + max(strings.IndexByte(line[from:], '}'), 0), setting
	case atLineStart && (kind == lineSettings || kind == yaml && operator == ":"):
		return from, settingEnd(line, from), setting
	case tight && operator == "=" && (n.allCaps || flag || kind == shell || kind == yaml || inString(line, start)):
		return from, bareEnd(line, from), in
	}
	// Unquoted text in source code is usually an expression.
	if until := settingEnd(line, from); until-from >= minSharedLen && atLineStart && looksRandom(line[from:until]) &&
		!strings.ContainsAny(line[from:until], "(){}[];, \"'`\\") {
		return from, until, in
	}
	return 0, 0, in
}

// firstArgument reports whether the quoted name at start is a call's first
// argument, as in getenv("DB_PASSWORD", "value").
func firstArgument(line string, start int, quoted bool) bool {
	return quoted && strings.HasSuffix(strings.TrimRight(line[:start], "\\\"'`"), "(")
}

// closingQuote finds the quote that ends the text from start. In a file that
// was put into JSON, every quote has the same number of backslashes before it.
func closingQuote(line string, start int, backslashes string, quote byte) int {
	for at := start; at < len(line); at++ {
		if line[at] != quote {
			continue
		}
		before := len(line[start:at]) - len(strings.TrimRight(line[start:at], `\`))
		if before == len(backslashes) {
			return at - before
		}
		if before < len(backslashes) {
			return start
		}
	}
	return start
}

// bareEnd ends an unquoted value the way a shell or a connection string does.
// Something that goes on as an expression is no value.
func bareEnd(line string, start int) int {
	end := start
	for end < len(line) && !isBlank(line[end]) && strings.IndexByte("\"'`;&|,()<>\\", line[end]) < 0 {
		end++
	}
	if end < len(line) && strings.IndexByte("(`<", line[end]) >= 0 {
		return start
	}
	if strings.HasPrefix(line[end:], `\u00`) {
		next := end + len(`\u0026`)
		if next < len(line) {
			return max(bareEnd(line, next), next)
		}
	}
	return end
}

// settingEnd takes the rest of the line, without a comment.
func settingEnd(line string, start int) int {
	value := line[start:]
	for _, mark := range []string{" #", "\t#", " ;", " //", `\n`, `\r`} {
		value, _, _ = strings.Cut(value, mark)
	}
	return start + len(strings.TrimRight(value, " \t\r\n"))
}

// inString reports whether line[at] is inside quotes or a web address's query.
func inString(line string, at int) bool {
	if at > 0 && strings.IndexByte("?&;", line[at-1]) >= 0 {
		return true
	}
	return slices.ContainsFunc([]byte("\"'`"), func(quote byte) bool {
		return openString(line[:at], 0, quote) || openString(line[:at], 1, quote)
	})
}

// openString reports whether text ends inside a string whose quotes have this
// many backslashes before them. An apostrophe inside a word opens none.
func openString(text string, backslashes int, quote byte) bool {
	open := false
	for at := range len(text) {
		if text[at] != quote || quote == '\'' && at > 0 && at+1 < len(text) && isWordByte(text[at-1]) && isWordByte(text[at+1]) {
			continue
		}
		if at-len(strings.TrimRight(text[:at], `\`)) == backslashes {
			open = !open
		}
	}
	return open
}
