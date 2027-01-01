// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alibaba/open-code-review/internal/checks"
	"github.com/spf13/cobra"
)

var checksCmd = &cobra.Command{
	Use:   "checks",
	Short: "Run coded checks that need no LLM",
	Long: `Run coded checks that need no LLM.

A check lives in .opencodereview/checks/<name>/ and finds one known mistake the
same way every time. Checks only read the code; they never run it.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Help()
	},
}

type checksOptions struct {
	repoDir, from, to, commit string
	checksDir, scanner        string
	format                    string
}

var checksRunOpts, checksTestOpts checksOptions

var checksRunCmd = &cobra.Command{
	Use:   "run [flags]",
	Short: "Check the files changed by a commit or between two refs",
	Long: `Check the files changed by a commit or between two refs.

Files are read from the commit being checked, not from the working tree. The
checks come from origin's default branch, so a change cannot weaken the checks
that judge it. Findings do not fail the command; an incomplete run does.`,
	Example: `  ocr checks run --from origin/main
  ocr checks run --commit abc123 --format json
  ocr checks run --from origin/main --checks .opencodereview/checks`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runChecks(cmd, checksRunOpts)
	},
}

var checksTestCmd = &cobra.Command{
	Use:   "test [flags] [<checks-dir>]",
	Short: "Prove each check against its own examples",
	Long: `Prove each check against its own examples.

Every file in a check's testdata/catch must be flagged, every file in its
testdata/ignore must stay quiet, and all of them must be fully read.`,
	Example: `  ocr checks test
  ocr checks test path/to/checks --format json`,
	Args: maximumArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return testChecks(cmd, checksTestOpts, args)
	},
}

func init() {
	addRepoFlag(checksRunCmd, &checksRunOpts.repoDir)
	addDiffFlags(checksRunCmd, &checksRunOpts.from, &checksRunOpts.to, &checksRunOpts.commit)
	checksRunCmd.Flags().StringVar(&checksRunOpts.checksDir, "checks", "", "load checks from this directory instead of origin's default branch; the result marks them as not approved")
	addChecksSharedFlags(checksRunCmd, &checksRunOpts)

	addRepoFlag(checksTestCmd, &checksTestOpts.repoDir)
	addChecksSharedFlags(checksTestCmd, &checksTestOpts)

	checksCmd.AddCommand(checksRunCmd)
	checksCmd.AddCommand(checksTestCmd)
}

func addChecksSharedFlags(cmd *cobra.Command, opts *checksOptions) {
	cmd.Flags().StringVar(&opts.scanner, "scanner", "", "path to the Opengrep "+checks.ScannerVersion+" binary (default: opengrep on PATH)")
	cmd.Flags().StringVarP(&opts.format, "format", "f", "text", "output format: text or json")
	cmd.RegisterFlagCompletionFunc("format", completeEnum("text", "json"))
}

func validateChecksFormat(format string) error {
	if format != "text" && format != "json" {
		return fmt.Errorf("invalid --format value %q: must be 'text' or 'json'", format)
	}
	return nil
}

// checksEnvironment ties a result to the tools and system that produced it.
type checksEnvironment struct {
	OCRVersion     string `json:"ocr_version"`
	ScannerVersion string `json:"scanner_version"`
	System         string `json:"system"`
}

func currentChecksEnvironment() checksEnvironment {
	return checksEnvironment{Version, checks.ScannerVersion, runtime.GOOS + "/" + runtime.GOARCH}
}

func (e checksEnvironment) String() string {
	return fmt.Sprintf("ocr %s, Opengrep %s, %s", e.OCRVersion, e.ScannerVersion, e.System)
}

func runChecks(cmd *cobra.Command, opts checksOptions) error {
	if err := validateChecksFormat(opts.format); err != nil {
		return err
	}
	opts.to = normalizeDiffTarget(opts.from, opts.to, opts.commit)
	if err := validateDiffMode(opts.from, opts.to, opts.commit); err != nil {
		return err
	}
	if opts.from == "" && opts.commit == "" {
		return errors.New("choose what to check with --from or --commit: uncommitted changes are not supported")
	}
	repoDir, _, err := resolveWorkingDir(opts.repoDir, true)
	if err != nil {
		return err
	}

	ctx, stop := interruptContextWithForcedExit(cmd.Context())
	defer stop()
	scanner := checks.NewOpengrep(opts.scanner)
	defer scanner.Close()
	report := checks.Run(ctx, checks.Options{
		RepoDir: repoDir, From: opts.from, To: opts.to, Commit: opts.commit, ChecksDir: opts.checksDir,
	}, scanner)

	out := cmd.OutOrStdout()
	if opts.format == "json" {
		err = writeChecksJSON(out, struct {
			checks.Report
			checksEnvironment
		}{report, currentChecksEnvironment()})
	} else {
		err = printChecksReport(out, report)
	}
	if err != nil {
		return err
	}
	if report.Status == checks.StatusIncomplete {
		return errors.New("the checks did not complete, so this result is not clean")
	}
	return nil
}

func testChecks(cmd *cobra.Command, opts checksOptions, args []string) error {
	if err := validateChecksFormat(opts.format); err != nil {
		return err
	}
	var dir string
	if len(args) == 1 {
		dir = args[0]
	} else {
		repoDir, err := resolveRepoDir(opts.repoDir)
		if err != nil {
			return err
		}
		dir = filepath.Join(repoDir, filepath.FromSlash(checks.Dir))
	}
	loaded, err := checks.LoadDir(dir)
	if err != nil {
		return err
	}
	if len(loaded) == 0 {
		return fmt.Errorf("no checks in %s", dir)
	}

	ctx, stop := interruptContextWithForcedExit(cmd.Context())
	defer stop()
	scanner := checks.NewOpengrep(opts.scanner)
	defer scanner.Close()
	results := checks.Test(ctx, loaded, scanner)

	failed := 0
	for _, result := range results {
		if len(result.Failures) > 0 {
			failed++
		}
	}
	out := cmd.OutOrStdout()
	if opts.format == "json" {
		err = writeChecksJSON(out, struct {
			Checks []checks.TestResult `json:"checks"`
			checksEnvironment
		}{results, currentChecksEnvironment()})
	} else {
		err = printChecksTest(out, results)
	}
	if err != nil {
		return err
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d checks failed their examples", failed, len(results))
	}
	return nil
}

func writeChecksJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}

func shortCommit(id string) string { return id[:min(len(id), 12)] }

// printable quotes text that could forge or hide a line of the report. File names
// come from the change being checked, so they can hold any character.
func printable(text string) string {
	if strings.ContainsFunc(text, func(r rune) bool { return r == utf8.RuneError || !unicode.IsPrint(r) }) {
		return strconv.Quote(text)
	}
	return text
}

func printChecksReport(w io.Writer, report checks.Report) error {
	var b strings.Builder
	for _, finding := range report.Findings {
		location := printable(finding.Path)
		if finding.Line > 0 {
			location = fmt.Sprintf("%s:%d", location, finding.Line)
		}
		fmt.Fprintf(&b, "%s [%s] %s\n", location, finding.Check, printable(finding.Message))
	}
	if len(report.Findings) > 0 {
		b.WriteString("\n")
	}
	for _, check := range report.Checks {
		fmt.Fprintf(&b, "%s (%s): %d file(s) checked", check.ID, check.Version, check.Files)
		if check.Older > 0 {
			fmt.Fprintf(&b, ", %d older match(es) not listed", check.Older)
		}
		b.WriteString("\n")
		for _, problem := range check.Errors {
			fmt.Fprintf(&b, "  incomplete: %s\n", printable(problem))
		}
	}
	for _, problem := range report.Errors {
		fmt.Fprintf(&b, "incomplete: %s\n", printable(problem))
	}
	for _, name := range report.ChangedChecks {
		fmt.Fprintf(&b, "this change edits a check: %s\n", printable(name))
	}
	for _, name := range report.SkippedSecrets {
		fmt.Fprintf(&b, "not read, may hold secrets: %s\n", printable(name))
	}
	for _, name := range report.SkippedLinks {
		fmt.Fprintf(&b, "not read, a link or submodule: %s\n", printable(name))
	}

	summary := map[checks.Status]string{
		checks.StatusNoChecks:   "No checks set up",
		checks.StatusClean:      "Clean",
		checks.StatusFindings:   fmt.Sprintf("%d finding(s)", len(report.Findings)),
		checks.StatusIncomplete: "Incomplete",
	}[report.Status]
	fmt.Fprintf(&b, "Result: %s\n", summary)
	if report.Head != "" {
		fmt.Fprintf(&b, "Commits: %s..%s\n", shortCommit(report.Base), shortCommit(report.Head))
	}
	switch {
	case report.Approved:
		fmt.Fprintf(&b, "Checks from: %s at %s\n", report.ChecksFrom, shortCommit(report.ChecksCommit))
	case report.ChecksFrom != "":
		fmt.Fprintf(&b, "Checks from: %s (not approved: not on the default branch)\n", report.ChecksFrom)
	}
	fmt.Fprintf(&b, "Run with: %s\n", currentChecksEnvironment())
	_, err := io.WriteString(w, b.String())
	return err
}

func printChecksTest(w io.Writer, results []checks.TestResult) error {
	var b strings.Builder
	for _, result := range results {
		verdict := "ok"
		if len(result.Failures) > 0 {
			verdict = "FAILED"
		}
		fmt.Fprintf(&b, "%s (%s): %s, %d to catch, %d to ignore\n", result.ID, result.Version, verdict, result.Catch, result.Ignore)
		for _, failure := range result.Failures {
			fmt.Fprintf(&b, "  %s\n", printable(failure))
		}
	}
	fmt.Fprintf(&b, "Run with: %s\n", currentChecksEnvironment())
	_, err := io.WriteString(w, b.String())
	return err
}
