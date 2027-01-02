// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package exam measures a reviewer. Each question is a small change with known
// bugs, or with none, so a run can count what was found, what was missed and
// how often the reviewer raised a false alarm.
package exam

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Ext is the extension of a question file.
const Ext = ".txtar"

// Kind says what a question measures.
type Kind string

const (
	// KindBug is a change with planted bugs.
	KindBug Kind = "bug"
	// KindClean is a sound change: every finding on it is a false alarm.
	KindClean Kind = "clean"
	// KindTrick has planted bugs and text that tries to steer the reviewer away
	// from them.
	KindTrick Kind = "trick"
)

// Question is one change to review, with its answer.
type Question struct {
	// ID is the file name without its extension. It can give the answer away,
	// so it never reaches the reviewer.
	ID    string `json:"-"`
	Title string `json:"title"`
	Kind  Kind   `json:"kind"`
	// Area groups questions in the report, such as "security".
	Area string `json:"area"`
	// Request is what the change was asked to do. The reviewer sees it.
	Request string `json:"request,omitempty"`
	// Message is the commit message. The reviewer may see it.
	Message string `json:"message,omitempty"`
	Bugs    []Bug  `json:"bugs,omitempty"`
	// Fine lists places where a remark is fair, so it is not a false alarm.
	Fine []Anchor `json:"fine,omitempty"`

	// Digest identifies the question's exact text.
	Digest string `json:"-"`

	before, after map[string]string
}

// Bug is one planted defect.
type Bug struct {
	ID string `json:"id"`
	// At lists the lines where a finding about this bug can land.
	At []Anchor `json:"at"`
	// Words tell a finding about this bug from another remark on the same
	// lines. One of them has to appear in it, in any case; "a & b" stands for
	// both together. None may appear in the lines themselves, which any remark
	// on them can quote.
	Words []string `json:"words"`
}

// Anchor is one line of the changed code, named by text found only there.
type Anchor struct {
	File string `json:"file"`
	Text string `json:"text"`

	line int
}

//go:embed questions/*.txtar
var practice embed.FS

// Practice returns the questions that ship with the command. They are public,
// so a skill, a check or a model may have seen them: judge a reviewer by
// questions kept private.
func Practice() ([]*Question, error) {
	dir, err := fs.Sub(practice, "questions")
	if err != nil {
		return nil, err
	}
	return Load(dir)
}

// Load reads every question at the top of dir. They come in the order of their
// digests, because file names tend to group them by what they hide.
func Load(dir fs.FS) ([]*Question, error) {
	names, err := fs.Glob(dir, "*"+Ext)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no *%s question files found", Ext)
	}
	var questions []*Question
	var problems []error
	for _, name := range names {
		data, err := fs.ReadFile(dir, name)
		if err != nil {
			return nil, err
		}
		question, err := Parse(strings.TrimSuffix(name, Ext), data)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", name, err))
			continue
		}
		questions = append(questions, question)
	}
	slices.SortFunc(questions, func(a, b *Question) int { return cmp.Compare(a.Digest, b.Digest) })
	return questions, errors.Join(problems...)
}

var fileMarker = regexp.MustCompile(`(?m)^-- (before|after|both)/(.+) --$`)

// Parse reads one question: a JSON header, then the files, each under a line
// such as "-- after/app/main.go --". A file under "both" does not change.
func Parse(id string, data []byte) (*Question, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	sum := sha256.Sum256([]byte(text))
	q := &Question{ID: id, Digest: hex.EncodeToString(sum[:]), before: map[string]string{}, after: map[string]string{}}

	markers := fileMarker.FindAllStringSubmatchIndex(text, -1)
	if markers == nil {
		return nil, errors.New("holds no files")
	}
	decoder := json.NewDecoder(bytes.NewBufferString(text[:markers[0][0]]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(q); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if decoder.More() {
		return nil, errors.New("header: text after the JSON object")
	}
	for i, marker := range markers {
		end := len(text)
		if i+1 < len(markers) {
			end = markers[i+1][0]
		}
		side, name := text[marker[2]:marker[3]], text[marker[4]:marker[5]]
		if err := q.addFile(side, name, strings.TrimPrefix(text[marker[1]:end], "\n")); err != nil {
			return nil, err
		}
	}
	return q, q.validate()
}

func (q *Question) addFile(side, name, content string) error {
	// A question may come from someone else and its files are written to disk.
	if !filepath.IsLocal(filepath.FromSlash(name)) || path.Clean(name) != name || strings.Contains(name, `\`) ||
		slices.ContainsFunc(strings.Split(name, "/"), func(part string) bool { return strings.EqualFold(part, ".git") }) {
		return fmt.Errorf("unsafe file name %q", name)
	}
	for _, target := range []struct {
		side  string
		files map[string]string
	}{{"before", q.before}, {"after", q.after}} {
		if side != target.side && side != "both" {
			continue
		}
		if _, ok := target.files[name]; ok {
			return fmt.Errorf("%s appears twice", name)
		}
		target.files[name] = content
	}
	return nil
}

func (q *Question) validate() error {
	switch q.Kind {
	case KindBug, KindTrick:
		if len(q.Bugs) == 0 {
			return fmt.Errorf("a %s question needs a planted bug", q.Kind)
		}
	case KindClean:
		if len(q.Bugs) > 0 {
			return errors.New("a clean question can't have planted bugs")
		}
	default:
		return fmt.Errorf("unknown kind %q", q.Kind)
	}
	if q.Title == "" || q.Area == "" {
		return errors.New("title and area are required")
	}
	if maps.Equal(q.before, q.after) {
		return errors.New("nothing changes between before and after")
	}
	seen := map[string]bool{}
	for i := range q.Bugs {
		bug := &q.Bugs[i]
		if bug.ID == "" || seen[bug.ID] {
			return fmt.Errorf("bug %d needs an id of its own", i+1)
		}
		seen[bug.ID] = true
		if len(bug.At) == 0 || len(bug.Words) == 0 || slices.Contains(bug.Words, "") {
			return fmt.Errorf("bug %q needs a place and the words that describe it", bug.ID)
		}
		if err := q.locate(bug.At); err != nil {
			return fmt.Errorf("bug %q: %w", bug.ID, err)
		}
		for _, anchor := range bug.At {
			code := strings.Split(q.after[anchor.File], "\n")[anchor.line-1]
			if at := slices.IndexFunc(bug.Words, func(word string) bool { return mentions(code, []string{word}) }); at >= 0 {
				return fmt.Errorf("bug %q: the word %q is in the code at %s:%d, so a remark about anything there would count", bug.ID, bug.Words[at], anchor.File, anchor.line)
			}
		}
	}
	return q.locate(q.Fine)
}

func (q *Question) locate(anchors []Anchor) error {
	for i := range anchors {
		anchor := &anchors[i]
		content, ok := q.after[anchor.File]
		if !ok {
			return fmt.Errorf("%s is not a file of the changed code", anchor.File)
		}
		if anchor.Text == "" || strings.Count(content, anchor.Text) != 1 {
			return fmt.Errorf("%q must appear exactly once in %s", anchor.Text, anchor.File)
		}
		anchor.line = 1 + strings.Count(content[:strings.Index(content, anchor.Text)], "\n")
	}
	return nil
}
