// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	nameToken = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:[.-][A-Za-z0-9_$]+)*`)

	// header lines name the file that the following lines come from. A line of a
	// diff or of a tool's answer carries a prefix, so none can pass for one.
	header = regexp.MustCompile(`^(?:<file path="([^"]+)">|==== FILE: (.+) ====|File: (.+?)(?: \(Total lines: \d+\))?|<current_file_path>\s*(.+?)\s*</current_file_path>)\r?$`)

	// beforeQuote is what can stand between a name and its quoted value:
	// name = "value", "name": "value", const name: string = 'value',
	// name("value"), getenv('NAME', 'value'), process.env.NAME || "value".
	// Group 1 is the quote that closes the name, 2 the operator, 3 what can mark
	// the string, as in f"value", 4 the backslashes and 5 the quote that open it.
	beforeQuote = regexp.MustCompile(`^(\\*["'` + "`" + `])?[\])]*(?:\[\d*\])?` +
		`((?:\s*\??:\s*|\s+)[A-Za-z][\w<>\[\]|*.? ]{0,40}?\s*=\s*|\s*(?::=|=>|[!=]==?|=|:-|:|\(|,|\|\||\?\?|\?:)\s*|\s+or\s+|\s+)` +
		`((?:[A-Za-z$@]{1,2})?)(\\*)(["'` + "`" + `])`)

	// beforeBare is the same for a value without quotes.
	beforeBare = regexp.MustCompile(`^(:-|\s*(?::=|=|:)\s*|\s+)`)

	// namedValue finds a name given as a value, as Kubernetes and .NET write it:
	// name: DB_PASSWORD, key="DbPassword".
	namedValue = regexp.MustCompile(`(?i)\b(?:name|key)\\*["']?\s*[:=]\s*\\*["']?([A-Za-z_$][\w$.-]*)`)
	valueOf    = regexp.MustCompile(`(?i)\bvalue\\*["']?\s*[:=]\s*(\\*)(["']?)`)

	// elementOf finds the same in an XML element: <property name="password">.
	elementOf = regexp.MustCompile(`(?i)<(?:property|entry|param(?:eter)?|init-param|setting)\s[^<>]*$`)

	// tfVariable opens a Terraform variable, and tfDefault holds its value.
	tfVariable = regexp.MustCompile(`^(?:\d+\|)?[+\- ]?[ \t]*variable[ \t]+"([^"]+)"[ \t]*\{`)
	tfDefault  = regexp.MustCompile(`\bdefault[ \t]*=[ \t]*"`)
	closing    = regexp.MustCompile(`^(?:\d+\|)?[+\- ]?\}`)

	// yamlBlock is a value that stands on the lines below its name.
	yamlBlock = regexp.MustCompile(`^[ \t]*:[ \t]+[|>][-+\d]{0,2}[ \t]*(?:#.*)?\r?\n?$`)
	// yamlMark can stand before a value: an anchor or a type.
	yamlMark = regexp.MustCompile(`^(?:(?:&[\w-]+|!![a-z]+|!unsafe)[ \t]+)+`)
	// yamlReference is an alias, an anchor for what follows on the lines below,
	// or a tag such as !Ref that looks the value up.
	yamlReference = regexp.MustCompile(`^(?:[*&][\w.-]+$|![A-Za-z])`)

	margin = regexp.MustCompile(`^(?:\d+\|)?[+\- ]?([ \t]*)`)
	// field is a line of a block that holds settings of its own.
	field = regexp.MustCompile(`^["']?[\w.-]+["']?[ \t]*[:=]`)

	dockerEnv = regexp.MustCompile(`(?i)^(?:\d+\|)?[+\- ]?[ \t]*env[ \t]+$`)

	linePrefix = regexp.MustCompile(`^(?:\d+\|)?[+\- ]?[ \t]*(?:-[ \t]+)?(?:(?i:export|env|arg|set|setx)[ \t]+)?(?://\S*:)?$`)
)

// section is the part of a prompt that is being read.
type section struct {
	kind filetype
	// named is set when the caller said which file the text comes from.
	named bool
	// scanned is set inside a whole file, whose lines carry no prefix. Nothing
	// in it may say that the text comes from another kind of file.
	scanned bool
}

// enter reports whether line starts or ends the text of a file.
func (s *section) enter(line string) bool {
	if s.named {
		return false
	}
	line = strings.TrimRight(line, "\r\n")
	switch {
	case s.scanned:
		if line != "</current_file_content>" {
			return false
		}
		*s = section{}
	case line == "<current_file_content>":
		s.scanned = true
	case line == "</file>":
		*s = section{}
	default:
		found := header.FindStringSubmatch(line)
		if found == nil {
			return false
		}
		s.kind = filetypeOf(slices.MaxFunc(found[1:], func(a, b string) int { return len(a) - len(b) }))
	}
	return true
}

// maskAssignments hides values that the name next to them gives away.
func (m *Masker) maskAssignments(text string, in section) string {
	var out strings.Builder
	out.Grow(len(text))
	var pending *name
	var below *block
	for line := range strings.SplitAfterSeq(text, "\n") {
		if in.enter(line) {
			pending, below = nil, nil
		}
		if below != nil {
			if value, inside := below.value(line); !inside {
				below = nil
			} else if value != "" {
				out.WriteString(strings.Replace(line, value, m.hideNamed(below.kind, value), 1))
				continue
			}
		}
		line = m.maskCommands(line, in.kind)
		if pending == nil && !mentionsCredential(line) {
			out.WriteString(line)
			continue
		}
		if in.kind == yaml && below == nil {
			below = blockBelow(line)
		}
		if in.kind == terraform {
			line, pending = m.maskVariable(line, pending)
		} else {
			line, pending = m.maskNamedValue(line, pending, in.kind)
		}
		out.WriteString(m.maskLine(line, in.kind))
	}
	return out.String()
}

// block is a YAML value that stands on the lines below its name.
type block struct {
	name
	indent int
}

func blockBelow(line string) *block {
	at := margin.FindStringSubmatchIndex(line)
	rest := strings.TrimPrefix(line[at[3]:], "- ")
	text := nameToken.FindString(rest)
	if text == "" || !strings.HasPrefix(rest, text) || !yamlBlock.MatchString(rest[len(text):]) {
		return nil
	}
	if n, ok := parseName(text); ok && !n.weak {
		return &block{name: n, indent: at[3] - at[2]}
	}
	return nil
}

// value returns what to hide of a line, and whether the line is in the block.
func (b *block) value(line string) (string, bool) {
	at := margin.FindStringSubmatchIndex(line)
	value := strings.TrimSpace(line[at[3]:])
	if value == "" {
		return "", true
	}
	if at[3]-at[2] <= b.indent {
		return "", false
	}
	if len(value) > maxValueLen || field.MatchString(value) || !b.holds(value, setting) {
		return "", true
	}
	return value, true
}

// maskVariable handles a Terraform variable, which has its name in front of the
// block and its value inside. It returns the name while the block is open.
func (m *Masker) maskVariable(line string, pending *name) (string, *name) {
	from := 0
	if at := tfVariable.FindStringSubmatchIndex(line); at != nil {
		pending = nil
		if n, ok := parseName(line[at[2]:at[3]]); ok && !n.weak {
			pending, from = &n, at[1]
		}
	} else if closing.MatchString(line) {
		return line, nil
	}
	if pending == nil {
		return line, nil
	}
	at := tfDefault.FindStringIndex(line[from:])
	if at == nil {
		return line, pending
	}
	start := from + at[1]
	end := closingQuote(line, start, "", '"')
	if end <= start || !pending.holds(line[start:end], setting) {
		return line, nil
	}
	return line[:start] + m.hideNamed(pending.kind, line[start:end]) + line[end:], nil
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
		if kind == markup {
			return m.maskElement(line, from, pending)
		}
		return line, pending
	}
	in := setting
	if kind.isCode() {
		in = variableValue
	}
	start := from + at[1]
	end := start
	if at[4] < at[5] {
		end = closingQuote(line, start, line[from+at[2]:from+at[3]], line[from+at[4]])
	} else if kind == yaml {
		end = settingEnd(line, start)
	}
	if end <= start || !pending.holds(line[start:end], in) {
		return line, nil
	}
	return line[:start] + m.hideNamed(pending.kind, line[start:end]) + line[end:], nil
}

// maskElement hides the text of an XML element whose name ends at from.
func (m *Masker) maskElement(line string, from int, n *name) (string, *name) {
	if !elementOf.MatchString(line[:from]) {
		return line, n
	}
	attributes, text, _ := strings.Cut(line[from:], ">")
	value, _, closed := strings.Cut(text, "</")
	if !closed || strings.Contains(attributes, "<") || !n.holds(value, setting) {
		return line, nil
	}
	start := from + len(attributes) + 1
	return line[:start] + m.hideNamed(n.kind, value) + line[start+len(value):], nil
}

func (m *Masker) maskLine(line string, kind filetype) string {
	var out strings.Builder
	open := quotes{line: line}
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
		valueStart, valueEnd, in := findValue(&open, start, end, n, kind)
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

// findValue returns where the value of the name at line[start:end] stands. It
// looks at a limited part of the line, which can be a whole minified file.
func findValue(open *quotes, start, end int, n name, kind filetype) (int, int, values) {
	line := open.line
	rest := line[end:min(len(line), end+maxOperatorLen)]
	in := literal
	switch {
	case kind.isSettings():
		in = setting
	case n.allCaps && strings.HasPrefix(rest, "="):
		in = setting
		if kind.isCode() {
			in = variableValue
		}
	}
	flag := strings.HasSuffix(line[:start], "--")
	if at := beforeQuote.FindStringSubmatchIndex(rest); at != nil {
		operator := strings.TrimSpace(rest[at[4]:at[5]])
		quotedName := at[2] >= 0
		mark, backslashes, quote := rest[at[6]:at[7]], rest[at[8]:at[9]], rest[at[10]]
		switch {
		case !quotedName && open.holds(start, len(backslashes), quote):
			// In "?password=" + x, that quote ends the string with the name.
			return 0, 0, in
		case quote == '`' && (mark+backslashes != "" || !kind.quotesWithBackticks(operator) || open.any(start)):
			return 0, 0, in
		case operator == "(" && n.verb, operator == "," && (n.verb || !firstArgument(line, start, quotedName)),
			n.task && !kind.isSettings():
			return 0, 0, in
		case operator == "" && !quotedName && !flag && !n.allCaps && (!kind.isSettings() || kind == shell || kind == docker):
		case operator == "" && quotedName:
		default:
			from := end + at[1]
			until := closingQuote(line, from, backslashes, quote)
			if at := strings.IndexByte(line[from:until], quote); at >= 0 && strings.ContainsAny(mark, "@rR") {
				until = from + at // a backslash escapes nothing here
			}
			if strings.ContainsAny(mark, "fF$") && strings.Contains(line[from:until], "{") {
				return 0, 0, in // f"{run(x)}" holds code
			}
			return from, until, in
		}
	}

	if start > 0 && line[start-1] == '<' && strings.HasPrefix(rest, ">") {
		window := line[end+1 : min(len(line), end+1+maxValueLen+1)]
		if value, _, closed := strings.Cut(window, "<"); closed && (kind == markup || !strings.ContainsAny(value, "(){}")) {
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
	atLineStart := start <= maxOperatorLen && linePrefix.MatchString(line[:start])
	switch {
	case operator == "" && flag:
		return from, bareEnd(line, from), literal
	case operator == "" && kind == docker && start <= maxOperatorLen && dockerEnv.MatchString(line[:start]):
		return from, settingEnd(line, from), setting
	case operator == "":
		return 0, 0, in
	case strings.HasSuffix(line[:start], "${"):
		window := line[from:min(len(line), from+maxValueLen+1)]
		return from, from + max(strings.IndexByte(window, '}'), 0), setting
	case atLineStart && kind == env && tight && operator == "=" && !strings.Contains(line[start:end], "."):
		return from, envEnd(line, from), setting
	case atLineStart && (kind == lineSettings || kind == env || kind == yaml && operator == ":"):
		until := settingEnd(line, from)
		if kind == yaml {
			from += len(yamlMark.FindString(line[from:until]))
			if yamlReference.MatchString(line[from:until]) {
				return 0, 0, in
			}
		}
		return from, until, setting
	case kind == yaml && operator == ":" && !tight && inFlow(line[:start]):
		return from, flowEnd(line, from), setting
	case tight && operator == "=" && (n.allCaps || flag || kind == shell || kind == docker || kind == yaml || open.inText(start)):
		return from, bareEnd(line, from), in
	}
	// Unquoted text in source code is usually an expression.
	if until := settingEnd(line, from); atLineStart && until-from >= minSharedLen && until-from <= maxValueLen &&
		!strings.ContainsAny(line[from:until], "(){}[];, \"'`\\") && looksRandom(line[from:until]) {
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
//
// Most languages let a backslash escape a quote, but a shell doesn't between
// single quotes, nor do some others. When more than one word follows such a
// quote, it can be code, so the value ends there.
func closingQuote(line string, start int, backslashes string, quote byte) int {
	window := line[start:min(len(line), start+maxValueLen+1+len(backslashes))]
	escaped := -1
	for at := range len(window) {
		if window[at] != quote {
			continue
		}
		before := at - len(strings.TrimRight(window[:at], `\`))
		if before < len(backslashes) {
			return start
		}
		// Two backslashes are one in the text, and escape no quote.
		if (before-len(backslashes))/(len(backslashes)+1)%2 == 1 {
			if escaped < 0 {
				escaped = at
			}
			continue
		}
		if escaped >= 0 && strings.ContainsAny(window[escaped:at], " \t<>") {
			return start + escaped
		}
		return start + at - len(backslashes)
	}
	return start
}

// bareEnd ends an unquoted value the way a shell or a connection string does.
// Something that goes on as an expression is no value.
func bareEnd(line string, start int) int {
	end, limit := start, min(len(line), start+maxValueLen+1)
	for end < limit {
		if strings.HasPrefix(line[end:], `\u00`) && end+len(`\u0026`) < len(line) {
			end += len(`\u0026`)
			continue
		}
		if isBlank(line[end]) || strings.IndexByte("\"'`;&|,()<>\\", line[end]) >= 0 {
			break
		}
		end++
	}
	if end < len(line) && strings.IndexByte("(`<", line[end]) >= 0 {
		return start
	}
	return min(end, len(line))
}

// envEnd ends a value in a file that is a list of settings to some programs and
// a script to a shell. What a shell would run stays visible.
func envEnd(line string, start int) int {
	limit := min(len(line), start+maxValueLen+1)
	for at := start; at < limit; at++ {
		next := byte('\n')
		if at+1 < len(line) {
			next = line[at+1]
		}
		switch c := line[at]; {
		case isBlank(c), c == '\\' && (next == 'n' || next == 'r'):
			return at
		case c == '(' || c == '`':
			return start
		case strings.IndexByte(";&|<>", c) >= 0 && !isBlank(next) && strings.IndexByte("!#%^", next) < 0 &&
			(!isDigit(next) || strings.Contains(firstWord(line[at:limit]), "/")):
			return at
		}
	}
	return limit
}

func firstWord(text string) string {
	if at := strings.IndexFunc(text, unicode.IsSpace); at >= 0 {
		return text[:at]
	}
	return text
}

// settingEnd takes the rest of the line, without a comment.
func settingEnd(line string, start int) int {
	value := line[start:min(len(line), start+maxValueLen+maxOperatorLen)]
	for _, mark := range []string{" #", "\t#", " ;", " //", `\n`, `\r`} {
		value, _, _ = strings.Cut(value, mark)
	}
	return start + len(strings.TrimRight(value, " \t\r\n"))
}

// inFlow reports whether before ends where an entry of {a: 1, b: 2} starts.
func inFlow(before string) bool {
	before = strings.TrimRight(before, " ")
	return strings.HasSuffix(before, "{") || strings.HasSuffix(before, ",")
}

func flowEnd(line string, start int) int {
	end := settingEnd(line, start)
	if at := strings.IndexAny(line[start:end], ",}"); at >= 0 {
		end = start + at
	}
	return start + len(strings.TrimRight(line[start:end], " "))
}

// quotes knows which strings are open at a place in a line. The places asked
// about have to go from left to right.
type quotes struct {
	line    string
	at      int
	slashes int // backslashes right before at
	// open has a row for each quote character, and a column for the number of
	// backslashes before it.
	open [len(quoteChars)][maxEscapes + 1]bool
}

const (
	quoteChars = "\"'`"
	maxEscapes = 3
)

// holds reports whether line[at] is inside a string whose quotes have this many
// backslashes before them. An apostrophe inside a word opens none.
func (q *quotes) holds(at, backslashes int, quote byte) bool {
	for ; q.at < at-1; q.at++ {
		c := q.line[q.at]
		if row := strings.IndexByte(quoteChars, c); row >= 0 && q.slashes <= maxEscapes {
			apostrophe := c == '\'' && q.at > 0 && isWordByte(q.line[q.at-1]) && isWordByte(q.line[q.at+1])
			if !apostrophe {
				q.open[row][q.slashes] = !q.open[row][q.slashes]
			}
		}
		if c == '\\' {
			q.slashes++
		} else {
			q.slashes = 0
		}
	}
	if backslashes > maxEscapes {
		return false
	}
	open := q.open[strings.IndexByte(quoteChars, quote)][backslashes]
	if at > 0 && q.line[at-1] == quote && q.slashes == backslashes {
		return !open
	}
	return open
}

// any reports whether line[at] is inside quotes, as they are or put into JSON.
func (q *quotes) any(at int) bool {
	return slices.ContainsFunc([]byte(quoteChars), func(quote byte) bool {
		return q.holds(at, 0, quote) || q.holds(at, 1, quote)
	})
}

// inText reports whether line[at] is inside quotes or a web address's query.
func (q *quotes) inText(at int) bool {
	return at > 0 && strings.IndexByte("?&;", q.line[at-1]) >= 0 || q.any(at)
}
