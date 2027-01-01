// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"context"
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

// Finding is a problem the change introduced.
type Finding struct {
	Check   string `json:"check"`
	Path    string `json:"path"`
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
func Run(ctx context.Context, opts Options) Report {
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
			result, findings := runCheck(ctx, repo, &checks[i], changes)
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

func runCheck(ctx context.Context, repo gitRepo, check *Check, changes []change) (CheckResult, []Finding) {
	result := CheckResult{ID: check.ID, Kind: check.Kind, Version: check.Version}
	var findings []Finding
	fail := func(err error) { result.Errors = append(result.Errors, errorLines(err)...) }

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
		result.Files++
		missing := check.missingText(content)
		if len(missing) == 0 {
			continue
		}
		fresh, err := introduces(ctx, repo, check, c, missing)
		switch {
		case err != nil:
			fail(fmt.Errorf("%s: %w", c.path, err))
		case fresh:
			findings = append(findings, Finding{Check: check.ID, Path: c.path, Message: check.Message})
		default:
			result.Older++
		}
	}
	return result, findings
}

// introduces reports whether the change is to blame for any of the missing
// expressions. An old version that lacked one already does not excuse the loss
// of another.
func introduces(ctx context.Context, repo gitRepo, check *Check, c change, missing []*regexp.Regexp) (bool, error) {
	if c.added || !isFile(c.oldMode) || !check.covers(c.oldPath) {
		return true, nil
	}
	old, err := repo.blob(ctx, c.oldBlob)
	if err != nil {
		return false, fmt.Errorf("the version before the change: %w", err)
	}
	before := check.missingText(old)
	return slices.ContainsFunc(missing, func(expression *regexp.Regexp) bool {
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
// flagged, and every ignore example has to stay quiet.
func Test(checks []Check) []TestResult {
	results := make([]TestResult, 0, len(checks))
	for i := range checks {
		check := &checks[i]
		result := TestResult{ID: check.ID, Version: check.Version, Catch: len(check.catch), Ignore: len(check.ignore)}
		result.Failures = testExamples(check)
		results = append(results, result)
	}
	return results
}

func testExamples(check *Check) []string {
	if len(check.catch) == 0 || len(check.ignore) == 0 {
		return []string{"needs at least one example in " + catchDir + " and one in " + ignoreDir}
	}
	var failures []string
	for _, group := range []struct {
		dir     string
		files   []file
		flagged bool
	}{{catchDir, check.catch, true}, {ignoreDir, check.ignore, false}} {
		for _, f := range group.files {
			flagged := len(check.missingText(f.content)) > 0
			switch {
			case !check.covers(f.path):
				failures = append(failures, fmt.Sprintf("%s%s is outside the check's paths, so it was not read", group.dir, f.path))
			case group.flagged && !flagged:
				failures = append(failures, group.dir+f.path+" was not flagged")
			case !group.flagged && flagged:
				failures = append(failures, group.dir+f.path+" was flagged")
			}
		}
	}
	return failures
}
