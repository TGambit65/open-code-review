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
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

const (
	// minSharedLen is the shortest value hidden wherever it turns up again, and
	// minSharedWordLen the same for a value made of letters alone. Others are
	// only hidden where a pattern found them: a local password such as
	// "postgres" is also an ordinary word all over the code.
	minSharedLen     = 8
	minSharedWordLen = 20
	// maxCachedBytes bounds the memory kept for already masked messages.
	maxCachedBytes = 64 << 20
)

var placeholder = regexp.MustCompile(`\[MASKED_SECRET_\d+:[a-z-]+\]`)

// Masker is safe for concurrent use. One Masker serves one run.
type Masker struct {
	mu       sync.Mutex
	byValue  map[string]string
	byHolder map[string]string
	shared   []string // alternating value, placeholder; longest value first
	replacer *strings.Replacer
	version  int

	cache      map[string]cached
	cacheBytes int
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
	if len(text) < 6 {
		return text
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// A conversation is sent again in full on every round, so nearly every
	// message has been masked before.
	hit, seen := m.cache[text]
	if seen && hit.version == m.version {
		return hit.text
	}
	out := hit.text
	if !seen {
		out = m.scan(text)
	}
	if m.replacer != nil {
		out = m.replacer.Replace(out)
	}
	if !seen {
		if m.cacheBytes += len(text) + len(out); m.cacheBytes > maxCachedBytes {
			m.cache, m.cacheBytes = map[string]cached{}, 0
		}
	}
	m.cache[text] = cached{version: m.version, text: out}
	return out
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
	if len(value) >= minSharedWordLen || len(value) >= minSharedLen && strings.ContainsFunc(value, notLetter) {
		// Longest first, so a value that contains another is replaced whole.
		at := 0
		for at < len(m.shared) && len(m.shared[at]) >= len(value) {
			at += 2
		}
		m.shared = slices.Insert(m.shared, at, value, holder)
		m.replacer = strings.NewReplacer(m.shared...)
		m.version++
	}
	return holder
}

func notLetter(r rune) bool { return !unicode.IsLetter(r) }

func (m *Masker) scan(text string) string {
	text = m.maskPrivateKeys(text)
	lower := strings.ToLower(text)
	for _, rule := range tokenRules {
		if !strings.Contains(lower, rule.hint) {
			continue
		}
		text = replaceGroup(rule.pattern, text, 1, func(groups []string) (string, bool) {
			if placeholder.MatchString(groups[0]) || rule.check != nil && !rule.check(groups[1]) {
				return "", false
			}
			return m.hide(rule.kind, groups[1]), true
		})
	}
	return m.maskAssignments(text)
}

// maskAssignments works line by line because the assignment patterns are slow
// and few lines hold a name they could match.
func (m *Masker) maskAssignments(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	for line := range strings.SplitAfterSeq(text, "\n") {
		if !mentionsCredential(line) {
			out.WriteString(line)
			continue
		}
		line = replaceGroup(quotedAssignment, line, 2, func(groups []string) (string, bool) {
			if !secretValue(groups[1], groups[2]) {
				return "", false
			}
			return m.hide(kindOf(groups[1]), groups[2]), true
		})
		// Inside a JSON string, a whole file is one line with "\n" spelled out.
		for part := range strings.SplitAfterSeq(line, `\n`) {
			body, hasBreak := strings.CutSuffix(part, `\n`)
			out.WriteString(replaceGroup(envAssignment, body, 3, func(groups []string) (string, bool) {
				if !envValue(groups[1], groups[2], groups[3]) {
					return "", false
				}
				return m.hide(kindOf(groups[1]), groups[3]), true
			}))
			if hasBreak {
				out.WriteString(`\n`)
			}
		}
	}
	return out.String()
}

func mentionsCredential(line string) bool {
	lower := strings.ToLower(line)
	return slices.ContainsFunc(credentialWords, func(word string) bool { return strings.Contains(lower, word) })
}

func (m *Masker) maskPrivateKeys(text string) string {
	hideChunk := func(chunk string) string { return m.hide("private-key", chunk) }
	if strings.Contains(text, "PRIVATE KEY") {
		text = replaceGroup(pemInLine, text, 2, func(groups []string) (string, bool) {
			return pemChunk.ReplaceAllStringFunc(groups[2], hideChunk), true
		})
		var out strings.Builder
		out.Grow(len(text))
		inside := false
		for line := range strings.SplitAfterSeq(text, "\n") {
			switch {
			case pemEnd.MatchString(line):
				inside = false
			case pemBegin.MatchString(line):
				inside = true
			case inside:
				line = pemChunk.ReplaceAllStringFunc(line, hideChunk)
			}
			out.WriteString(line)
		}
		text = out.String()
	}
	return replaceGroup(keyBodyLine, text, 1, func(groups []string) (string, bool) {
		s := shapeOf(groups[1])
		if !s.lower || !s.upper || !s.digit || s.entropy < 4.5 {
			return "", false
		}
		return hideChunk(groups[1]), true
	})
}

func kindOf(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "pass"), strings.HasSuffix(lower, "pwd"):
		return "password"
	case strings.Contains(lower, "token"):
		return "token"
	case strings.Contains(lower, "key"):
		return "key"
	default:
		return "secret"
	}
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
