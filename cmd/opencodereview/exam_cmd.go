// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/alibaba/open-code-review/internal/exam"
	"github.com/alibaba/open-code-review/internal/ocrhome"
	"github.com/spf13/cobra"
)

var examCmd = &cobra.Command{
	Use:   "exam",
	Short: "Measure how many planted bugs a reviewer finds",
	Long: `Measure how many planted bugs a reviewer finds, and how often it raises a
false alarm.

Each question is a small change with known bugs, or with none. The score comes
from comparing places and words, so grading needs no AI. Questions that ship
with the command are public practice; keep your own in a private folder and pass
it with --questions.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
}

type examOptions struct {
	questions, out, format, reviewer string
	repeat, limit                    int
}

var examOpts, examPrepareOpts examOptions

var examRunCmd = &cobra.Command{
	Use:   "run [flags] [-- <review flags>]",
	Short: "Have ocr review every question and score it",
	Long: `Have ocr review every question and score it.

Each question is one review by your configured AI. At a usage limit, or when two
reviews in a row don't finish, the exam stops and keeps what it has: run the same
command again to go on. Flags after -- are passed to every review.`,
	Example: `  ocr exam run
  ocr exam run --questions ~/private-questions --repeat 3
  ocr exam run --reviewer ./ocr-old --out before
  ocr exam run -- --model gpt-5.6 --effort high`,
	RunE: func(cmd *cobra.Command, args []string) error { return runExam(cmd, examOpts, args) },
}

var examPrepareCmd = &cobra.Command{
	Use:   "prepare --out <dir> [flags]",
	Short: "Write the questions out for a reviewer that works outside ocr",
	Long: `Write the questions out for a reviewer that works outside ocr, such as a
coding agent that follows the delegation skill. The folder tells it what to do
and holds no answers. Score it with "ocr exam grade".`,
	Example: `  ocr exam prepare --out exam-agent --reviewer "my agent"`,
	Args:    cobra.NoArgs,
	RunE:    func(cmd *cobra.Command, args []string) error { return prepareExam(cmd, examPrepareOpts) },
}

var examGradeCmd = &cobra.Command{
	Use:   "grade <dir>",
	Short: "Score the answers in an exam folder",
	Example: `  ocr exam grade exam-agent
  ocr exam grade exam-agent --questions ~/private-questions --format json`,
	Args: exactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error { return gradeExam(cmd, examOpts, args[0]) },
}

var examCompareCmd = &cobra.Command{
	Use:     "compare <before> <after>",
	Short:   "Show what changed between two exams",
	Example: `  ocr exam compare before after --questions ~/private-questions`,
	Args:    exactArgs(2),
	RunE:    func(cmd *cobra.Command, args []string) error { return compareExams(cmd, examOpts, args[0], args[1]) },
}

var examCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Check that every question file is sound",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, args []string) error { return checkExam(cmd, examOpts) },
}

func init() {
	for _, cmd := range []*cobra.Command{examRunCmd, examPrepareCmd, examGradeCmd, examCompareCmd, examCheckCmd} {
		opts := &examOpts
		if cmd == examPrepareCmd {
			opts = &examPrepareOpts
		}
		cmd.Flags().StringVar(&opts.questions, "questions", "", "folder of question files (default: the practice questions)")
		examCmd.AddCommand(cmd)
	}
	for _, cmd := range []*cobra.Command{examRunCmd, examGradeCmd, examCompareCmd} {
		cmd.Flags().StringVarP(&examOpts.format, "format", "f", "text", "output format: text or json")
		cmd.RegisterFlagCompletionFunc("format", completeEnum("text", "json"))
	}
	examRunCmd.Flags().StringVar(&examOpts.reviewer, "reviewer", "", "path to the ocr binary that reviews (default: this one)")
	examRunCmd.Flags().StringVar(&examOpts.out, "out", "", "folder that keeps the exam (default: one per setup, under the OCR home folder)")
	examRunCmd.Flags().IntVar(&examOpts.repeat, "repeat", 1, "ask every question this many times, since an AI's answers vary")
	examRunCmd.Flags().IntVar(&examOpts.limit, "limit", 0, "review at most this many questions now (0 = all)")
	examPrepareCmd.Flags().StringVar(&examPrepareOpts.reviewer, "reviewer", "agent", "name of the reviewer, for the report")
	examPrepareCmd.Flags().StringVar(&examPrepareOpts.out, "out", "", "folder to write")
	examPrepareCmd.MarkFlagRequired("out")
}

func examQuestions(folder string) ([]*exam.Question, error) {
	if folder == "" {
		return exam.Practice()
	}
	questions, err := exam.Load(os.DirFS(folder))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", folder, err)
	}
	return questions, nil
}

func runExam(cmd *cobra.Command, opts examOptions, reviewArgs []string) error {
	if err := validateChecksFormat(opts.format); err != nil {
		return err
	}
	if opts.repeat < 1 || opts.limit < 0 {
		return errors.New("--repeat must be at least 1 and --limit at least 0")
	}
	if at := cmd.ArgsLenAtDash(); len(reviewArgs) > 0 && at != 0 {
		return errors.New("put the flags for the review after --")
	}
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return err
	}
	ctx, stop := interruptContextWithForcedExit(cmd.Context())
	defer stop()

	program := exam.Program{Path: opts.reviewer, Args: reviewArgs}
	if program.Path == "" {
		if program.Path, err = os.Executable(); err != nil {
			return err
		}
	} else if program.Path, err = filepath.Abs(program.Path); err != nil {
		return err
	}
	setup := exam.NewSetup(exam.ModeNative, questions, opts.repeat)
	setup.Args = slices.Clone(reviewArgs)
	if setup.Reviewer, setup.ReviewerDigest, err = program.Identify(ctx); err != nil {
		return err
	}
	if opts.out, err = examFolder(opts.out, setup); err != nil {
		return err
	}
	sitting, err := exam.Open(opts.out, setup, questions)
	if err != nil {
		return err
	}
	stderr := cmd.ErrOrStderr()
	fmt.Fprintf(stderr, "[ocr] exam folder: %s\n", opts.out)
	stopped, err := sitting.Run(ctx, program.Review, opts.limit, func(done, total int, name string) {
		fmt.Fprintf(stderr, "[ocr] %d of %d answered, reviewing %s\n", done, total, name)
	})
	if err != nil {
		return err
	}
	if err := printExamReport(cmd, sitting, opts.format); err != nil {
		return err
	}
	if stopped != "" {
		fmt.Fprintf(stderr, "[ocr] stopped early: %s\n[ocr] run the same command again to go on\n", stopped)
	}
	return nil
}

// examFolder gives every setup its own folder, so the same command picks up its
// own exam again and another one never mixes with it.
func examFolder(out string, setup exam.Setup) (string, error) {
	if out != "" {
		return filepath.Abs(out)
	}
	home, err := ocrhome.Dir()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(setup)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return filepath.Join(home, "exams", hex.EncodeToString(sum[:])[:12]), nil
}

func printExamReport(cmd *cobra.Command, sitting *exam.Exam, format string) error {
	report, err := sitting.Report()
	if err != nil {
		return err
	}
	if format == "json" {
		return writeChecksJSON(cmd.OutOrStdout(), report)
	}
	_, err = fmt.Fprint(cmd.OutOrStdout(), sanitizeTerminal(report.Text()))
	return err
}

func prepareExam(cmd *cobra.Command, opts examOptions) error {
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return err
	}
	setup := exam.NewSetup(exam.ModeDelegated, questions, 1)
	setup.Reviewer = opts.reviewer
	out, err := filepath.Abs(opts.out)
	if err != nil {
		return err
	}
	sitting, err := exam.Open(out, setup, questions)
	if err != nil {
		return err
	}
	if err := sitting.Prepare(context.WithoutCancel(cmd.Context())); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Wrote %d question(s) to %s\nTell the reviewer to follow %s, then run: ocr exam grade %s\n",
		len(questions), out, filepath.Join(out, exam.InstructionsFile), opts.out)
	return nil
}

func gradeExam(cmd *cobra.Command, opts examOptions, dir string) error {
	if err := validateChecksFormat(opts.format); err != nil {
		return err
	}
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return err
	}
	sitting, err := exam.Resume(dir, questions)
	if err != nil {
		return err
	}
	return printExamReport(cmd, sitting, opts.format)
}

func compareExams(cmd *cobra.Command, opts examOptions, before, after string) error {
	if err := validateChecksFormat(opts.format); err != nil {
		return err
	}
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return err
	}
	reports := make([]*exam.Report, 2)
	for i, dir := range []string{before, after} {
		sitting, err := exam.Resume(dir, questions)
		if err != nil {
			return err
		}
		if reports[i], err = sitting.Report(); err != nil {
			return err
		}
	}
	comparison, err := exam.Compare(reports[0], reports[1])
	if err != nil {
		return err
	}
	if opts.format == "json" {
		return writeChecksJSON(cmd.OutOrStdout(), comparison)
	}
	_, err = fmt.Fprint(cmd.OutOrStdout(), sanitizeTerminal(comparison.Text()))
	return err
}

func checkExam(cmd *cobra.Command, opts examOptions) error {
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return err
	}
	bugs := 0
	for _, q := range questions {
		bugs += len(q.Bugs)
		fmt.Fprintf(cmd.OutOrStdout(), "%-28s %-6s %-14s %d bug(s)\n", q.ID, q.Kind, q.Area, len(q.Bugs))
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%d question(s), %d planted bug(s)\n", len(questions), bugs)
	return nil
}
