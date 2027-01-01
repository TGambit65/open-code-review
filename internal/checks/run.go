// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	allowedext "github.com/alibaba/open-code-review/internal/config/allowlist"
	"github.com/alibaba/open-code-review/internal/gitcmd"
)

// Status is the outcome of a run. Incomplete wins over every other outcome.
type Status string

const (
	StatusNoChecks   Status = "no_checks"
	StatusClean      Status = "clean"
	StatusFindings   Status = "findings"
	StatusIncomplete Status = "incomplete"
)

// Options selects what to check and where the checks come from.
type Options struct {
	RepoDir          string
	From, To, Commit string
	ChecksDir        string // empty loads the checks from origin's default branch
}

// Finding is a problem the change introduced. Line is 0 when the whole file is
// at fault, such as when required text is missing.
type Finding struct {
	Check   string `json:"check"`
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	EndLine int    `json:"end_line,omitempty"`
	Message string `json:"message"`
}

// CheckResult says what one check did. Older counts matches that were there
// before the change.
type CheckResult struct {
	ID      string   `json:"id"`
	Kind    Kind     `json:"kind"`
	Version string   `json:"version"`
	Files   int      `json:"files"`
	Older   int      `json:"older_matches"`
	Errors  []string `json:"errors,omitempty"`
}

// Report is the full record of a run.
type Report struct {
	Status         Status        `json:"status"`
	Base           string        `json:"base,omitempty"`
	Head           string        `json:"head,omitempty"`
	ChecksFrom     string        `json:"checks_from,omitempty"`
	ChecksCommit   string        `json:"checks_commit,omitempty"`
	Approved       bool          `json:"checks_approved"`
	Checks         []CheckResult `json:"checks"`
	Findings       []Finding     `json:"findings"`
	ChangedChecks  []string      `json:"changed_checks,omitempty"`
	SkippedSecrets []string      `json:"skipped_secret_files,omitempty"`
	SkippedLinks   []string      `json:"skipped_links,omitempty"`
	Errors         []string      `json:"errors,omitempty"`
}

func (r *Report) fail(err error) { r.Errors = append(r.Errors, errorLines(err)...) }

func errorLines(err error) []string {
	return strings.Split(err.Error(), "\n")
}

// Run checks the files changed between two commits. Everything that stops it
// from giving a full answer ends up in the report as incomplete.
func Run(ctx context.Context, opts Options, scan *Opengrep) Report {
	return run(ctx, opts, scan)
}

func run(ctx context.Context, opts Options, scan scanner) Report {
	report := Report{Checks: []CheckResult{}, Findings: []Finding{}}
	repo := gitRepo{opts.RepoDir, gitcmd.New(4)}

	checks, err := loadChecks(ctx, repo, opts, &report)
	if err != nil {
		report.fail(err)
	}
	changes, err := loadChanges(ctx, repo, opts, &report)
	if err != nil {
		report.fail(err)
	}
	if len(report.Errors) == 0 {
		for i := range checks {
			result, findings := runCheck(ctx, repo, &checks[i], changes, scan)
			report.Checks = append(report.Checks, result)
			report.Findings = append(report.Findings, findings...)
		}
	}

	failed := func(r CheckResult) bool { return len(r.Errors) > 0 }
	switch {
	case len(report.Errors) > 0 || slices.ContainsFunc(report.Checks, failed):
		report.Status = StatusIncomplete
	case len(checks) == 0:
		report.Status = StatusNoChecks
	case len(report.Findings) > 0:
		report.Status = StatusFindings
	default:
		report.Status = StatusClean
	}
	return report
}

func loadChecks(ctx context.Context, repo gitRepo, opts Options, report *Report) ([]Check, error) {
	if opts.ChecksDir != "" {
		report.ChecksFrom = opts.ChecksDir
		return LoadDir(opts.ChecksDir)
	}
	ref, commit, err := repo.defaultBranch(ctx)
	if err != nil {
		return nil, err
	}
	report.ChecksFrom, report.ChecksCommit, report.Approved = ref, commit, true
	return repo.checksAt(ctx, commit)
}

func loadChanges(ctx context.Context, repo gitRepo, opts Options, report *Report) ([]change, error) {
	base, head, err := repo.endpoints(ctx, opts.From, opts.To, opts.Commit)
	if err != nil {
		return nil, err
	}
	report.Base, report.Head = base, head
	all, err := repo.changes(ctx, base, head)
	if err != nil {
		return nil, err
	}
	var kept []change
	for _, c := range all {
		if c.oldPath != c.path && inChecksDir(c.oldPath) {
			report.ChangedChecks = append(report.ChangedChecks, c.oldPath)
		}
		if inChecksDir(c.path) {
			report.ChangedChecks = append(report.ChangedChecks, c.path)
			// A check's own examples contain the mistake on purpose.
			continue
		}
		if c.deleted {
			continue
		}
		if !isFile(c.mode) {
			report.SkippedLinks = append(report.SkippedLinks, c.path)
			continue
		}
		if c.secret = allowedext.IsSecretPath(c.path); c.secret {
			report.SkippedSecrets = append(report.SkippedSecrets, c.path)
		}
		kept = append(kept, c)
	}
	return kept, nil
}

func inChecksDir(name string) bool { return strings.HasPrefix(name, Dir+"/") }

func runCheck(ctx context.Context, repo gitRepo, check *Check, changes []change, scan scanner) (CheckResult, []Finding) {
	result := CheckResult{ID: check.ID, Kind: check.Kind, Version: check.Version}
	var findings []Finding
	fail := func(err error) { result.Errors = append(result.Errors, errorLines(err)...) }

	byPath := map[string]change{}
	var files []file
	for _, c := range changes {
		if !check.covers(c.path) {
			continue
		}
		if c.secret {
			// The change picks its own file names, so a skipped file can't pass as clean.
			fail(fmt.Errorf("%s: may hold secrets, so it was not read", c.path))
			continue
		}
		content, err := repo.blob(ctx, c.blob)
		if err != nil {
			fail(fmt.Errorf("%s: %w", c.path, err))
			continue
		}
		byPath[c.path] = c
		files = append(files, file{c.path, content})
	}
	result.Files = len(files)

	matches, err := findMatches(ctx, check, files, scan)
	if err != nil {
		fail(err)
	}
	var suspects []change
	for _, f := range files {
		if len(matches[f.path]) > 0 {
			suspects = append(suspects, byPath[f.path])
		}
	}
	earlier, unread := oldMatches(ctx, repo, check, suspects, scan)
	if err := ctx.Err(); err != nil {
		// An interrupted scan of the old versions would blame the change for old matches.
		fail(err)
		return result, nil
	}
	for _, c := range suspects {
		if err := unread[c.oldPath]; err != nil {
			fail(fmt.Errorf("%s: the version before the change: %w", c.path, err))
			continue
		}
		fresh, err := newMatches(ctx, repo, check, c, matches[c.path], earlier[c.oldPath])
		if err != nil {
			fail(fmt.Errorf("%s: %w", c.path, err))
			continue
		}
		result.Older += len(matches[c.path]) - len(fresh)
		for _, match := range fresh {
			findings = append(findings, Finding{Check: check.ID, Path: c.path, Line: match.start, EndLine: match.end, Message: check.Message})
		}
	}
	return result, findings
}

func findMatches(ctx context.Context, check *Check, files []file, scan scanner) (map[string][]span, error) {
	if check.Kind == KindPattern {
		return scan.scan(ctx, check.rule, files)
	}
	matches := map[string][]span{}
	for _, f := range files {
		if len(check.missingText(f.content)) > 0 {
			matches[f.path] = []span{{}}
		}
	}
	return matches, nil
}

// oldMatches runs the check on the version before the change. A version that
// can't be scanned, such as one with a syntax error, has no entry, so its file's
// matches all count as new. One that git can't read is returned in unread.
func oldMatches(ctx context.Context, repo gitRepo, check *Check, changes []change, scan scanner) (matches map[string][]span, unread map[string]error) {
	var files []file
	unread = map[string]error{}
	seen := map[string]bool{}
	for _, c := range changes {
		if c.added || !isFile(c.oldMode) || !check.covers(c.oldPath) || seen[c.oldPath] {
			continue
		}
		seen[c.oldPath] = true
		content, err := repo.blob(ctx, c.oldBlob)
		if err != nil {
			unread[c.oldPath] = err
			continue
		}
		files = append(files, file{c.oldPath, content})
	}
	if len(files) == 0 {
		return nil, unread
	}
	if matches, err := findMatches(ctx, check, files, scan); err == nil {
		return matches, unread
	}
	readable := map[string][]span{}
	for _, f := range files {
		if matches, err := findMatches(ctx, check, []file{f}, scan); err == nil {
			readable[f.path] = matches[f.path]
		}
	}
	return readable, unread
}

// newMatches drops the matches that were there before the change: the old
// version has to match too, at the same untouched lines. An edit elsewhere can
// turn an untouched line into a mistake, so the lines alone don't decide.
func newMatches(ctx context.Context, repo gitRepo, check *Check, c change, matches, earlier []span) ([]span, error) {
	if len(earlier) == 0 {
		return matches, nil
	}
	if check.Kind == KindRequiredText {
		lost, err := losesText(ctx, repo, check, c)
		if err != nil || !lost {
			return nil, err
		}
		return matches, nil
	}
	hunks, err := repo.hunks(ctx, c.oldBlob, c.blob)
	if err != nil {
		return nil, err
	}
	earlier = slices.Clone(earlier)
	var fresh []span
	for _, match := range matches {
		old, untouched := before(hunks, match)
		at := slices.Index(earlier, old)
		if !untouched || at < 0 {
			fresh = append(fresh, match)
			continue
		}
		earlier = slices.Delete(earlier, at, at+1)
	}
	return fresh, nil
}

// losesText reports whether the change removed a required expression that the
// old version still had, even if the old version already lacked another one.
func losesText(ctx context.Context, repo gitRepo, check *Check, c change) (bool, error) {
	old, err := repo.blob(ctx, c.oldBlob)
	if err != nil {
		return false, err
	}
	content, err := repo.blob(ctx, c.blob)
	if err != nil {
		return false, err
	}
	before := check.missingText(old)
	return slices.ContainsFunc(check.missingText(content), func(expression *regexp.Regexp) bool {
		return !slices.Contains(before, expression)
	}), nil
}

// TestResult is the outcome of one check's own examples.
type TestResult struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	Catch    int      `json:"catch_examples"`
	Ignore   int      `json:"ignore_examples"`
	Failures []string `json:"failures,omitempty"`
}

// Test proves each check against its examples: every catch example has to be
// flagged, every ignore example has to stay quiet, and all have to be fully read.
func Test(ctx context.Context, checks []Check, scan *Opengrep) []TestResult {
	return test(ctx, checks, scan)
}

func test(ctx context.Context, checks []Check, scan scanner) []TestResult {
	results := make([]TestResult, 0, len(checks))
	for i := range checks {
		check := &checks[i]
		result := TestResult{ID: check.ID, Version: check.Version, Catch: len(check.catch), Ignore: len(check.ignore)}
		failures, err := testExamples(ctx, check, scan)
		if err != nil {
			failures = append(failures, errorLines(err)...)
		}
		result.Failures = failures
		results = append(results, result)
	}
	return results
}

func testExamples(ctx context.Context, check *Check, scan scanner) ([]string, error) {
	if len(check.catch) == 0 || len(check.ignore) == 0 {
		return nil, errors.New("needs at least one example in " + catchDir + " and one in " + ignoreDir)
	}
	var failures []string
	var examples []file
	for _, group := range []struct {
		dir   string
		files []file
	}{{catchDir, check.catch}, {ignoreDir, check.ignore}} {
		for _, f := range group.files {
			if !check.covers(f.path) {
				failures = append(failures, fmt.Sprintf("%s%s is outside the check's paths, so it was not read", group.dir, f.path))
				continue
			}
			examples = append(examples, file{group.dir + f.path, f.content})
		}
	}
	matches, err := findMatches(ctx, check, examples, scan)
	if err != nil {
		return failures, err
	}
	for _, f := range examples {
		flagged := len(matches[f.path]) > 0
		switch {
		case strings.HasPrefix(f.path, catchDir) && !flagged:
			failures = append(failures, f.path+" was not flagged")
		case strings.HasPrefix(f.path, ignoreDir) && flagged:
			failures = append(failures, f.path+" was flagged")
		}
	}
	return failures, nil
}
