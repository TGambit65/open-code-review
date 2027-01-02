// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/alibaba/open-code-review/internal/config/rules"
	"github.com/alibaba/open-code-review/internal/exam"
	"github.com/alibaba/open-code-review/internal/llm"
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
command again to go on. It goes on only with the same questions, options and AI
settings. Flags after -- are passed to every review.

An exam that isn't finished exits with an error, after printing the score so far.`,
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
coding agent that follows the delegation skill. Give it only the "work" folder,
which tells it what to do and holds no answers. Keep the question files out of
its reach. Score it with "ocr exam grade".`,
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

var examDecideCmd = &cobra.Command{
	Use:   "decide <dir> <finding> <answer>",
	Short: "Say what one finding is about when its words don't",
	Long: `Say what one finding is about when its words don't.

Grading looks for words, so a right finding in other words ends up under "To
check by hand". Name the finding by its number in the report, and answer with the
planted bug that it is about. Answer "fair" for a remark that is fine but about
something else, "wrong" for a false alarm, and "undo" to go back to the words.`,
	Example: `  ocr exam decide before c07.2 double-refund
  ocr exam decide before c07.2 undo`,
	Args: exactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {
		return decideExam(cmd, examOpts, args[0], args[1], args[2])
	},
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
	for _, cmd := range []*cobra.Command{examRunCmd, examPrepareCmd, examGradeCmd, examDecideCmd, examCompareCmd, examCheckCmd} {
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

	if reviewArgs, err = absolutePaths(reviewArgs, "rule", "background-file"); err != nil {
		return err
	}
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
	if setup.Settings, err = examSettings(ctx, reviewArgs); err != nil {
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
	err = printExamReport(cmd, sitting, opts.format)
	if stopped != "" && (err == nil || errors.Is(err, errExamUnfinished)) {
		fmt.Fprintf(stderr, "[ocr] stopped early: %s\n[ocr] run the same command again to go on\n", stopped)
	}
	return err
}

// absolutePaths repeats the files that these flags name with their whole path,
// since every review runs in the folder of its own question.
func absolutePaths(args []string, flags ...string) ([]string, error) {
	parsed, _, err := examReviewFlags(args)
	if err != nil {
		return nil, err
	}
	args = slices.Clone(args)
	for _, name := range flags {
		value := parsed.Flag(name).Value.String()
		if value == "" || filepath.IsAbs(value) {
			continue
		}
		path, err := filepath.Abs(value)
		if err != nil {
			return nil, err
		}
		args = append(args, "--"+name+"="+path)
	}
	return args, nil
}

// examReviewFlags passes flags it doesn't know, since the reviewer can be
// another build.
func examReviewFlags(args []string) (*cobra.Command, *reviewOptions, error) {
	var opts reviewOptions
	flags := &cobra.Command{FParseErrWhitelist: cobra.FParseErrWhitelist{UnknownFlags: true}}
	registerReviewFlags(flags, &opts)
	if err := flags.ParseFlags(args); err != nil {
		return nil, nil, fmt.Errorf("flags for the review: %w", err)
	}
	return flags, &opts, nil
}

// errExamUnfinished keeps a script from taking part of a score for all of it.
var errExamUnfinished = errors.New("the exam isn't finished, so this result covers only part of it")

// examSettings returns what a review takes from the user's configuration. An
// exam that went on after one of these changed would mix two reviewers.
func examSettings(ctx context.Context, reviewArgs []string) (map[string]string, error) {
	_, opts, err := examReviewFlags(reviewArgs)
	if err != nil {
		return nil, err
	}
	path, err := defaultConfigPath()
	if err != nil {
		return nil, err
	}
	cfg, err := LoadAppConfig(path)
	if err != nil {
		return nil, fmt.Errorf("load app config: %w", err)
	}
	if cfg == nil {
		cfg = &Config{}
	}
	language := cmp.Or(configuredLanguage(cfg), "English")
	if !isEnglish(language) {
		return nil, fmt.Errorf("an exam is graded by looking for English words, but ocr is set to answer in %s: run \"ocr config set language English\" for the exam", language)
	}
	effort, err := resolveEffort(cfg, opts.effort)
	if err != nil {
		return nil, err
	}
	endpoint, err := llm.ResolveEndpointWithOptions(path, llm.ResolveOptions{Provider: opts.provider, Model: opts.model, Context: ctx})
	if err != nil {
		return nil, fmt.Errorf("resolve LLM endpoint: %w", err)
	}
	resolver, filter, err := rules.NewResolver("", opts.rulePath, rules.ResolverOptions{})
	if err != nil {
		return nil, err
	}
	var layers []string
	if canonical, ok := resolver.(interface{ CanonicalConfig() []string }); ok {
		layers = canonical.CanonicalConfig()
	}
	ruleSet, err := digestOf(layers, filter)
	if err != nil {
		return nil, err
	}
	servers := map[string]MCPServerConfig{}
	for name, server := range cfg.MCPServers {
		// These hold credentials, which can change without changing the review.
		server.Env, server.Headers = nil, nil
		servers[name] = server
	}
	other, err := digestOf(sanitizeEndpointHost(endpoint.URL), endpoint.Protocol, endpoint.ExtraBody, cfg.MaxTokens, servers)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"provider": endpoint.Provider, "model": endpoint.Model, "effort": string(effort), "language": language,
		"rules": ruleSet, "other AI settings": other,
	}, nil
}

func isEnglish(language string) bool {
	language = strings.ToLower(strings.TrimSpace(language))
	return language == "en" || strings.HasPrefix(language, "en-") || strings.HasPrefix(language, "en_") || strings.Contains(language, "english")
}

func digestOf(values ...any) (string, error) {
	data, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:12], nil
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
	name, err := digestOf(setup)
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "exams", name), nil
}

func printExamReport(cmd *cobra.Command, sitting *exam.Exam, format string) error {
	report, err := sitting.Report()
	if err != nil {
		return err
	}
	return printExamResult(cmd, format, report, report.Text(), report.Complete)
}

func printExamResult(cmd *cobra.Command, format string, result any, text string, complete bool) error {
	var err error
	if format == "json" {
		err = writeChecksJSON(cmd.OutOrStdout(), result)
	} else {
		_, err = fmt.Fprint(cmd.OutOrStdout(), sanitizeTerminal(text))
	}
	if err == nil && !complete {
		err = errExamUnfinished
	}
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
	work, err := sitting.Prepare(cmd.Context())
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Wrote %d question(s) to %s\nGive the reviewer only that folder and tell it to follow %s in it, then run: ocr exam grade %s\n",
		len(questions), work, exam.InstructionsFile, opts.out)
	return nil
}

func gradeExam(cmd *cobra.Command, opts examOptions, dir string) error {
	if err := validateChecksFormat(opts.format); err != nil {
		return err
	}
	sitting, err := openExam(opts, dir)
	if err != nil {
		return err
	}
	return printExamReport(cmd, sitting, opts.format)
}

func openExam(opts examOptions, dir string) (*exam.Exam, error) {
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return nil, err
	}
	return exam.Resume(dir, questions)
}

func decideExam(cmd *cobra.Command, opts examOptions, dir, finding, about string) error {
	sitting, err := openExam(opts, dir)
	if err != nil {
		return err
	}
	if err := sitting.Decide(finding, about); err != nil {
		return err
	}
	report, err := sitting.Report()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Saved. Bugs found: %s\n", report.Bugs)
	return err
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
	return printExamResult(cmd, opts.format, comparison, comparison.Text(), comparison.Complete)
}

func checkExam(cmd *cobra.Command, opts examOptions) error {
	questions, err := examQuestions(opts.questions)
	if err != nil {
		return err
	}
	slices.SortFunc(questions, func(a, b *exam.Question) int { return cmp.Compare(a.ID, b.ID) })
	bugs := 0
	for _, q := range questions {
		bugs += len(q.Bugs)
		fmt.Fprintf(cmd.OutOrStdout(), "%-28s %-6s %-14s %d bug(s)\n", q.ID, q.Kind, q.Area, len(q.Bugs))
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%d question(s), %d planted bug(s)\n", len(questions), bugs)
	return nil
}
