// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/alibaba/open-code-review/internal/gitcmd"
)

const (
	modeRegular    = "100644"
	modeExecutable = "100755"
)

var objectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

type gitRepo struct {
	dir    string
	runner *gitcmd.Runner
}

func (r gitRepo) output(ctx context.Context, args ...string) (string, error) {
	out, err := r.runner.Output(ctx, r.dir, args...)
	if err != nil {
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return string(out), nil
}

func (r gitRepo) commit(ctx context.Context, ref string) (string, error) {
	out, err := r.output(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	id := strings.TrimSpace(out)
	if err != nil || !objectID.MatchString(id) {
		return "", fmt.Errorf("%q is not a commit in this repository", ref)
	}
	return id, nil
}

func (r gitRepo) blob(ctx context.Context, id string) ([]byte, error) {
	out, err := r.output(ctx, "cat-file", "blob", id)
	return []byte(out), err
}

// endpoints resolves the same comparison as ocr review: merge-base(from, to)
// against to, or a commit against its first parent.
func (r gitRepo) endpoints(ctx context.Context, from, to, commit string) (base, head string, err error) {
	if commit != "" {
		if head, err = r.commit(ctx, commit); err != nil {
			return "", "", err
		}
		out, err := r.output(ctx, "rev-list", "--parents", "-n", "1", head)
		if err != nil {
			return "", "", err
		}
		if ids := strings.Fields(out); len(ids) > 1 {
			return ids[1], head, nil
		}
		empty, err := r.runner.OutputWithInput(ctx, r.dir, strings.NewReader(""), "hash-object", "-t", "tree", "--stdin")
		if err != nil {
			return "", "", fmt.Errorf("git hash-object: %w", err)
		}
		return strings.TrimSpace(string(empty)), head, nil
	}
	start, err := r.commit(ctx, from)
	if err != nil {
		return "", "", err
	}
	if head, err = r.commit(ctx, to); err != nil {
		return "", "", err
	}
	out, err := r.output(ctx, "merge-base", start, head)
	if err != nil {
		return "", "", fmt.Errorf("no common commit between %q and %q", from, to)
	}
	return strings.TrimSpace(out), head, nil
}

type change struct {
	path, oldPath  string
	mode, oldMode  string
	blob, oldBlob  string
	added, deleted bool
	secret         bool
}

func isFile(mode string) bool { return mode == modeRegular || mode == modeExecutable }

// changes lists every changed path. It reads the tree objects, so neither the
// working tree nor a .gitignore, .gitattributes or .gitmodules in the change can
// hide a file. -l0 keeps diff.renameLimit from turning a large move into new files.
func (r gitRepo) changes(ctx context.Context, base, head string) ([]change, error) {
	out, err := r.output(ctx, "diff-tree", "-r", "-z", "--raw", "--no-abbrev", "--find-renames", "-l0", "--ignore-submodules=none", "--end-of-options", base, head)
	if err != nil {
		return nil, err
	}
	fields := strings.Split(strings.TrimSuffix(out, "\x00"), "\x00")
	var changes []change
	for i := 0; i < len(fields) && fields[i] != ""; {
		meta := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(meta) != 5 || i+1 >= len(fields) {
			return nil, errors.New("git diff-tree gave an unexpected result")
		}
		c := change{oldMode: meta[0], mode: meta[1], oldBlob: meta[2], blob: meta[3], oldPath: fields[i+1], path: fields[i+1]}
		i += 2
		switch meta[4][0] {
		case 'A':
			c.added = true
		case 'D':
			c.deleted = true
		case 'R', 'C':
			if i >= len(fields) {
				return nil, errors.New("git diff-tree gave an unexpected result")
			}
			c.path = fields[i]
			i++
		}
		changes = append(changes, c)
	}
	return changes, nil
}

var hunkHeader = regexp.MustCompile(`(?m)^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// hunk replaces oldCount lines with the count lines that start at line start of
// the new version. A pure deletion has count 0 and sits after line start.
type hunk struct{ oldCount, start, count int }

func (r gitRepo) hunks(ctx context.Context, oldBlob, blob string) ([]hunk, error) {
	if oldBlob == blob {
		return nil, nil
	}
	out, err := r.output(ctx, "diff", "--no-ext-diff", "--no-textconv", "--text", "--no-color", "-U0", "--inter-hunk-context=0", "--end-of-options", oldBlob, blob)
	if err != nil {
		return nil, err
	}
	number := func(text string) int {
		if text == "" {
			return 1
		}
		n, _ := strconv.Atoi(text)
		return n
	}
	var hunks []hunk
	for _, match := range hunkHeader.FindAllStringSubmatch(out, -1) {
		hunks = append(hunks, hunk{number(match[1]), number(match[2]), number(match[3])})
	}
	return hunks, nil
}

// before returns where an untouched span was in the old version. It reports
// false when the change touched or split the span.
func before(hunks []hunk, s span) (span, bool) {
	shift := 0
	for _, h := range hunks {
		first, last := h.start, h.start+h.count-1
		if h.count == 0 {
			if s.start <= h.start && h.start < s.end {
				return span{}, false
			}
			first, last = h.start+1, h.start
		}
		if s.start <= last && first <= s.end {
			return span{}, false
		}
		if last < s.start {
			shift += h.oldCount - h.count
		}
	}
	return span{s.start + shift, s.end + shift}, true
}

// checksAt loads the checks stored in a commit.
func (r gitRepo) checksAt(ctx context.Context, commit string) ([]Check, error) {
	out, err := r.output(ctx, "ls-tree", "-r", "-z", "--full-tree", commit, "--", Dir+"/")
	if err != nil {
		return nil, err
	}
	var files []file
	for entry := range strings.SplitSeq(strings.TrimSuffix(out, "\x00"), "\x00") {
		if entry == "" {
			continue
		}
		meta, name, ok := strings.Cut(entry, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			return nil, errors.New("git ls-tree gave an unexpected result")
		}
		if !isFile(fields[0]) {
			return nil, fmt.Errorf("%s is not a regular file", name)
		}
		content, err := r.blob(ctx, fields[2])
		if err != nil {
			return nil, err
		}
		files = append(files, file{strings.TrimPrefix(name, Dir+"/"), content})
	}
	return parseChecks(files)
}

// defaultBranch resolves the remote's default branch as git last recorded it.
func (r gitRepo) defaultBranch(ctx context.Context) (ref, commit string, err error) {
	hint := errors.New("the default branch of origin is unknown: run 'git remote set-head origin --auto', or pass --checks <dir>")
	out, err := r.output(ctx, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
	if err != nil {
		return "", "", hint
	}
	ref = strings.TrimSpace(out)
	if commit, err = r.commit(ctx, ref); err != nil {
		return "", "", hint
	}
	return strings.TrimPrefix(ref, "refs/remotes/"), commit, nil
}

// LoadDir loads the checks in a directory on disk.
func LoadDir(dir string) ([]Check, error) {
	var files []file
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		content, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		files = append(files, file{filepath.ToSlash(relative), content})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load checks: %w", err)
	}
	return parseChecks(files)
}
