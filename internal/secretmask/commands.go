// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"regexp"
	"strings"
)

// commandRule finds a password by its place in a command or an address. The
// last group is the value, and the ones before it a quote that may open it.
type commandRule struct {
	kind    string
	hint    string // lowercase substring every match contains
	pattern *regexp.Regexp
	// address is set when the value ends at an @ and not at a blank or a quote.
	address bool
}

const urlUser = `(["'])?\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@'"` + "`" + `\\]*`

var commandRules = []commandRule{
	// A password can hold an @, and careless ones a slash.
	{kind: "url-password", hint: "://", pattern: regexp.MustCompile(urlUser + `:([^\s'"` + "`" + `\\<>/?#]{3,})@[A-Za-z0-9\[$]`), address: true},
	{kind: "url-password", hint: "://", pattern: regexp.MustCompile(urlUser + `:([^\s'"` + "`" + `\\<>@]{3,})@[A-Za-z0-9\[$]`), address: true},
	{kind: "password", hint: "curl", pattern: regexp.MustCompile(`\bcurl\b[^\n]*?\s(?:-u|--user)[ =]*(["'])?[^\s:"']+:(["'])?([^\s"'\\]{3,})`)},
	{kind: "password", hint: "mysql", pattern: regexp.MustCompile(`\bmysql(?:dump|admin|import)?\b[^\n|;&]*?\s-p(["'])?([^\s"'\\]{4,})`)},
	{kind: "password", hint: "identified", pattern: regexp.MustCompile(`(?i)\b(?:user|grant)\b[^\n]*?\bidentified\s+(?:with\s+\S+\s+)?by\s+\\*(["'])([^\s"'\\]{4,})`)},
}

// endsWord are the characters at which a shell ends a word and may run what
// follows.
const endsWord = ";&|<>()"

// maskCommands hides passwords in commands and addresses. What a shell could
// run stays visible, so a value without quotes ends where its word does.
func (m *Masker) maskCommands(line string, kind filetype) string {
	lower := strings.ToLower(line)
	for _, rule := range commandRules {
		if !strings.Contains(lower, rule.hint) {
			continue
		}
		var out strings.Builder
		done := 0
		for _, at := range rule.pattern.FindAllStringSubmatchIndex(line, -1) {
			start, end := at[len(at)-2], at[len(at)-1]
			if start < done {
				continue
			}
			end = rule.end(line, start, end, openedBy(at), kind.hasValueAt(line, at[0]))
			value := line[start:end]
			if len(value) < 2 || len(value) > maxValueLen || placeholder.MatchString(value) || !commandPassword(value) {
				continue
			}
			out.WriteString(line[done:start])
			out.WriteString(m.hideNamed(rule.kind, value))
			done = end
		}
		if done > 0 {
			out.WriteString(line[done:])
			line = out.String()
		}
	}
	return line
}

// openedBy returns where the quote before the value stands, or -1.
func openedBy(at []int) int {
	quote := -1
	for group := 2; group < len(at)-2; group += 2 {
		quote = max(quote, at[group])
	}
	return quote
}

// hasValueAt reports whether a setting's value starts at line[at], with nothing
// else before it on the line that a shell would run.
func (f filetype) hasValueAt(line string, at int) bool {
	return f == lineSettings && strings.HasSuffix(strings.TrimRight(line[:at], " "), "=") ||
		f == yaml && strings.HasSuffix(strings.TrimRight(line[:at], " "), ":")
}

// end returns where the value at line[start:end] really ends. Alone means that
// its address is all there is, as it is for one right after a quote.
func (r commandRule) end(line string, start, end, quote int, alone bool) int {
	word := end
	if at := strings.IndexAny(line[start:end], endsWord); at >= 0 {
		word = start + at
	}
	opens, closes := shellQuote(line, quote)
	switch {
	case closes:
		return start
	case opens && !r.address:
		if until := closingQuote(line, start, "", line[quote]); until > start {
			return until
		}
	case r.address && (opens || alone):
		// Even then it can be a command, as in package.json. What follows one
		// sign is none, since the host is part of it.
		at := strings.IndexAny(line[start:end], ";&|")
		if at < 0 || !strings.ContainsAny(line[start+at+1:end], ";&|/") {
			return end
		}
	}
	if word < end && r.address && strings.Trim(line[start:word], "0123456789") == "" {
		return start // a port
	}
	return word
}

// shellQuote reports what a shell makes of the quote at line[at]: whether it
// opens a string, and whether it closes one. A string in a string is read as a
// command line of its own.
func shellQuote(line string, at int) (opens, closes bool) {
	if at < 0 || at > maxValueLen {
		return false, false
	}
	inside, from := byte(0), 0
	for i := 0; i < at; i++ {
		switch c := line[i]; {
		case c == '\\' && inside != '\'':
			if i++; i == at {
				return false, false
			}
		case c == inside:
			inside = 0
		case inside == 0 && strings.IndexByte(quoteChars, c) >= 0:
			inside, from = c, i+1
		}
	}
	switch inside {
	case 0:
		return true, false
	case line[at]:
		return false, true
	case '"':
		return shellQuote(line[from:], at-from)
	}
	return false, false
}

// commandPassword skips the words documentation writes in user:password@host, and
// the port and path of an address that has an @ further on.
func commandPassword(value string) bool {
	word := strings.ToLower(strings.Trim(value, "[]"))
	switch word {
	case "pass", "pwd", "pw", "x-oauth-basic":
		return false
	}
	if port, _, hasPath := strings.Cut(value, "/"); hasPath && strings.Trim(port, "0123456789") == "" {
		return false
	}
	return stands(word) && stands(value)
}
