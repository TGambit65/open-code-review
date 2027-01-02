// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package secretmask keeps credential values out of the text sent to an AI.
//
// Each value is replaced by a placeholder that names its kind, so a reviewer
// can still report a hardcoded credential without being shown it. The same
// value always gets the same placeholder within one run.
//
// Detection is by shape and by name. It lowers the chance that a credential
// leaves the machine; it cannot promise that none does.
package secretmask

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

const (
	// minSharedLen is the shortest named value that is hidden when it turns up
	// again without its name.
	minSharedLen = 16
	maxValueLen  = 512
	// maxOperatorLen bounds what can stand between a name and its value.
	maxOperatorLen = 200
	minKeyLine     = 40
	// maxCachedBytes bounds the memory kept for already masked messages.
	maxCachedBytes = 64 << 20
)

var placeholder = regexp.MustCompile(`\[MASKED_SECRET_\d+:[a-z-]+\]`)

// Masker is safe for concurrent use. One Masker serves one run.
type Masker struct {
	mu       sync.Mutex
	byValue  map[string]string
	byHolder map[string]string
	shared   []sharedValue // longest first
	version  int

	cache      map[string]cached
	cacheBytes int
}

// sharedValue is hidden wherever it stands, not only where a rule found it.
type sharedValue struct {
	value, holder string
	// quoted values are only hidden again at the start of a string. Whoever
	// writes the change decides what follows "password:", and could put a piece
	// of their own code there to have it hidden from the reviewer as well.
	quoted bool
}

type cached struct {
	version int
	text    string
}

func New() *Masker {
	return &Masker{byValue: map[string]string{}, byHolder: map[string]string{}, cache: map[string]cached{}}
}

// Mask returns text with every recognized credential value replaced.
func (m *Masker) Mask(text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mask(text)
}

// MaskFile is Mask for text known to come from file.
func (m *Masker) MaskFile(file, text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.scan(text, section{kind: filetypeOf(file), named: true})
}

// MaskQuote is MaskFile for a few lines quoted out of their context. It also
// hides every value hidden so far, since the quote can lack the line that gave
// the value away.
func (m *Masker) MaskQuote(file, text string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	text = m.scan(text, section{kind: filetypeOf(file), named: true})
	values := make([]string, 0, len(m.byValue))
	for value := range m.byValue {
		values = append(values, value)
	}
	slices.SortFunc(values, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for _, value := range values {
		text = replaceWhole(text, value, m.byValue[value], false)
	}
	return text
}

// Hidden counts the different values hidden so far.
func (m *Masker) Hidden() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byValue)
}

func (m *Masker) known() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *Masker) mask(text string) string {
	if len(text) < 6 {
		return text
	}
	// A conversation is sent again in full on every round, so nearly every
	// message has been masked before.
	hit, seen := m.cache[text]
	if seen && hit.version == m.version {
		return hit.text
	}
	out := hit.text
	if !seen {
		out = m.scan(text, section{})
	}
	for _, s := range m.shared {
		out = replaceWhole(out, s.value, s.holder, s.quoted)
	}
	if !seen {
		if m.cacheBytes += len(text) + len(out); m.cacheBytes > maxCachedBytes {
			m.cache, m.cacheBytes = map[string]cached{}, 0
		}
	}
	m.cache[text] = cached{version: m.version, text: out}
	return out
}

// replaceWhole replaces value where it is not part of a longer word. It leaves
// placeholders alone, which a value such as "SECRET_1" would break.
func replaceWhole(text, value, holder string, quoted bool) string {
	if !strings.Contains(text, value) {
		return text
	}
	var out strings.Builder
	last := 0
	for from := 0; ; {
		at := strings.Index(text[from:], value)
		if at < 0 {
			break
		}
		at += from
		end := at + len(value)
		from = at + 1
		switch {
		case isWordByte(value[0]) && at > 0 && isWordByte(text[at-1]) && !escapedBefore(text, at),
			isWordByte(value[len(value)-1]) && end < len(text) && isWordByte(text[end]),
			quoted && (at == 0 || strings.IndexByte("\"'`", text[at-1]) < 0),
			insidePlaceholder(text, at, end):
			continue
		}
		out.WriteString(text[last:at])
		out.WriteString(holder)
		last, from = end, end
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

// escapedBefore reports whether the letter before at belongs to an escape such
// as \n, as in a file that was put into JSON.
func escapedBefore(text string, at int) bool {
	return at >= 2 && text[at-2] == '\\' && strings.IndexByte("nrt", text[at-1]) >= 0
}

func insidePlaceholder(text string, start, end int) bool {
	open := strings.LastIndex(text[max(0, start-64):start], "[MASKED_SECRET_")
	return open >= 0 && !strings.Contains(text[max(0, start-64)+open:start], "]") && strings.Contains(text[end:min(len(text), end+64)], "]")
}

// Restore puts hidden values back into code quoted by the AI, so the quote can
// be matched against the real file. A value is only restored when one of the
// sources contains it: a placeholder written by someone else, or asked for by
// text planted in the code, must not pull a credential out of another file.
func (m *Masker) Restore(code string, sources ...string) string {
	if !strings.Contains(code, "[MASKED_SECRET_") {
		return code
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return placeholder.ReplaceAllStringFunc(code, func(holder string) string {
		value, ok := m.byHolder[holder]
		if !ok || !slices.ContainsFunc(sources, func(source string) bool { return strings.Contains(source, value) }) {
			return holder
		}
		return value
	})
}

func (m *Masker) hide(kind, value string) string {
	if holder, ok := m.byValue[value]; ok {
		return holder
	}
	holder := fmt.Sprintf("[MASKED_SECRET_%d:%s]", len(m.byValue)+1, kind)
	m.byValue[value] = holder
	m.byHolder[holder] = value
	return holder
}

// share has value hidden where it turns up again.
func (m *Masker) share(value string, quoted bool) {
	s := sharedValue{value: value, holder: m.byValue[value], quoted: quoted}
	at, found := slices.BinarySearchFunc(m.shared, s, func(a, b sharedValue) int {
		return cmp.Or(len(b.value)-len(a.value), strings.Compare(a.value, b.value))
	})
	if !found {
		m.shared = slices.Insert(m.shared, at, s)
		m.version++
	}
}

// hideNamed hides a value that only the text around it marks as a credential.
func (m *Masker) hideNamed(kind, value string) string {
	value = unescapeHTML.Replace(value)
	holder := m.hide(kind, value)
	if len(value) >= minSharedLen && looksRandom(value) && !couldBeCode(value) {
		m.share(value, true)
	}
	return holder
}

// couldBeCode reports whether value holds a sign that can end a string or start
// a command. Whether it does depends on lines that a diff may not even show.
func couldBeCode(value string) bool {
	return strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(";&|<>(){}[],'\"`\\*#", r)
	})
}

// unclearLines returns the lines of text, counted from 0, where MaskFile hides
// a value that could also be code.
func (m *Masker) unclearLines(file, text string) []int {
	var lines []int
	for i, line := range strings.Split(m.MaskFile(file, text), "\n") {
		if slices.ContainsFunc(placeholder.FindAllString(line, -1), func(holder string) bool {
			return couldBeCode(m.byHolder[holder])
		}) {
			lines = append(lines, i)
		}
	}
	return lines
}

// unescapeHTML undoes what the JSON encoder does to these characters, so that a
// value gets one placeholder in both forms.
var unescapeHTML = strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">")

func (m *Masker) scan(text string, in section) string {
	text = m.maskPrivateKeys(text)
	lower := strings.ToLower(text)
	for _, rule := range tokenRules {
		if !strings.Contains(lower, rule.hint) {
			continue
		}
		text = replaceGroup(rule.pattern, text, 1, func(groups []string) (string, bool) {
			if placeholder.MatchString(groups[1]) || rule.check != nil && !rule.check(groups[1]) {
				return "", false
			}
			if rule.named {
				return m.hideNamed(rule.kind, groups[1]), true
			}
			holder := m.hide(rule.kind, groups[1])
			m.share(groups[1], false)
			return holder, true
		})
	}
	return m.maskAssignments(text, in)
}

func (m *Masker) maskPrivateKeys(text string) string {
	hideChunk := func(chunk string) string { return m.hideNamed("private-key", chunk) }
	if strings.Contains(text, "PRIVATE KEY") {
		text = replaceGroup(pemInLine, text, 2, func(groups []string) (string, bool) {
			return pemChunk.ReplaceAllStringFunc(groups[2], hideChunk), true
		})
		text = maskKeyBlocks(text, hideChunk)
	}
	return replaceGroup(keyBodyLine, text, 1, func(groups []string) (string, bool) {
		s := shapeOf(groups[1])
		if !s.lower || !s.upper || !s.digit || s.entropy < 4.5 {
			return "", false
		}
		return hideChunk(groups[1]), true
	})
}

// maskKeyBlocks hides the lines between BEGIN and END. Only lines that can
// belong to a key count, and the first other line ends it, so that a BEGIN put
// in a comment can't have the code below it hidden.
func maskKeyBlocks(text string, hide func(string) string) string {
	var out strings.Builder
	out.Grow(len(text))
	inside, margin := false, ""
	for line := range strings.SplitAfterSeq(text, "\n") {
		if at := pemLine.FindStringSubmatchIndex(line); !inside || at == nil {
			inside, margin = pemBegin.MatchString(line) && !pemEnd.MatchString(line), ""
		} else if at[4] >= 0 {
			body := line[at[4]:at[5]]
			if len(body) >= minKeyLine {
				margin = line[at[2]:at[3]] + "|"
			} else if inside = false; margin != line[at[2]:at[3]]+"|" {
				// Only the last line is short, and it looks like the others.
				body = ""
			}
			if body != "" {
				line = line[:at[4]] + hide(body) + line[at[5]:]
			}
		}
		out.WriteString(line)
	}
	return out.String()
}

// replaceGroup rewrites one capture group of every match and leaves the rest of
// the text, and so its lines and columns before the value, as they were.
func replaceGroup(pattern *regexp.Regexp, text string, group int, rewrite func(groups []string) (string, bool)) string {
	matches := pattern.FindAllStringSubmatchIndex(text, -1)
	if matches == nil {
		return text
	}
	var out strings.Builder
	last := 0
	for _, match := range matches {
		groups := make([]string, len(match)/2)
		for i := range groups {
			if match[2*i] >= 0 {
				groups[i] = text[match[2*i]:match[2*i+1]]
			}
		}
		replacement, ok := rewrite(groups)
		if !ok {
			continue
		}
		out.WriteString(text[last:match[2*group]])
		out.WriteString(replacement)
		last = match[2*group+1]
	}
	out.WriteString(text[last:])
	return out.String()
}
