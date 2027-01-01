// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ScannerVersion is the only Opengrep release these checks run with.
const ScannerVersion = "1.33.1"

// scannerDigests pins the release binaries that were signature-checked and
// tested. A platform without an entry is unsupported, not assumed to work.
var scannerDigests = map[string]string{
	"linux/amd64": "46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808",
}

const (
	scanBatchSize    = 500
	scanBatchTimeout = 10 * time.Minute
	ruleTimeout      = 30 // seconds for one rule on one file
)

type span struct{ start, end int }

// scanner finds the places a check's rule matches. matches is keyed by file
// path. A file that was not fully read has to be an error.
type scanner interface {
	scan(ctx context.Context, rule []byte, files []file) (matches map[string][]span, err error)
}

// Opengrep runs the pinned Opengrep binary.
type Opengrep struct {
	path    string
	digests map[string]string
	binary  string
	workDir string
}

// NewOpengrep prepares the scanner at path, or the one on PATH when path is
// empty. Nothing is checked until a pattern check needs it. Call Close after use.
func NewOpengrep(path string) *Opengrep {
	return &Opengrep{path: path, digests: scannerDigests}
}

// Close removes the scanner's private working files.
func (o *Opengrep) Close() error {
	if o.workDir == "" {
		return nil
	}
	return os.RemoveAll(o.workDir)
}

// prepare copies the binary while hashing it and only ever runs that copy, so
// the bytes that were verified are the bytes that execute.
func (o *Opengrep) prepare() error {
	if o.binary != "" {
		return nil
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	want, ok := o.digests[platform]
	if !ok {
		return fmt.Errorf("pattern checks have not been tested on %s yet", platform)
	}
	source := o.path
	if source == "" {
		found, err := exec.LookPath("opengrep")
		if err != nil {
			return fmt.Errorf("Opengrep %s was not found: install it or pass --scanner <path>", ScannerVersion)
		}
		source = found
	}
	in, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open the scanner: %w", err)
	}
	defer in.Close()
	if o.workDir == "" {
		if o.workDir, err = os.MkdirTemp("", "ocr-checks-*"); err != nil {
			return err
		}
	}
	target := filepath.Join(o.workDir, "opengrep")
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	digest := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, digest), in)
	if err = errors.Join(err, out.Close()); err != nil {
		return fmt.Errorf("copy the scanner: %w", err)
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != want {
		return fmt.Errorf("%s is not the tested Opengrep %s: its SHA-256 is %s, expected %s", source, ScannerVersion, got, want)
	}
	o.binary = target
	return nil
}

func (o *Opengrep) scan(ctx context.Context, rule []byte, files []file) (map[string][]span, error) {
	if len(files) == 0 {
		return nil, nil
	}
	if err := o.prepare(); err != nil {
		return nil, err
	}
	matches := map[string][]span{}
	var failures []error
	for batch := range slices.Chunk(files, scanBatchSize) {
		if err := o.scanBatch(ctx, rule, batch, matches); err != nil {
			failures = append(failures, err)
		}
	}
	return matches, errors.Join(failures...)
}

type opengrepOutput struct {
	Version string `json:"version"`
	Results []struct {
		Path  string `json:"path"`
		Start struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
	} `json:"results"`
	Errors []struct {
		Path    string `json:"path"`
		Message string `json:"message"`
	} `json:"errors"`
	Paths struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
	SkippedRules []json.RawMessage `json:"skipped_rules"`
}

func (o *Opengrep) scanBatch(ctx context.Context, rule []byte, files []file, matches map[string][]span) error {
	root, err := os.MkdirTemp(o.workDir, "scan-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	if err := os.WriteFile(filepath.Join(root, ruleFile), rule, 0o600); err != nil {
		return err
	}

	// A numbered directory per file keeps repository paths away from the
	// scanner, so ignore files, odd names and traversal have nothing to act on.
	// The base name stays because the scanner picks the language from it.
	names := make(map[string]string, len(files))
	args := []string{"scan", "--config", ruleFile, "--json", "--disable-nosem", "--disable-version-check",
		"--no-git-ignore", "--max-target-bytes=0", "--timeout", strconv.Itoa(ruleTimeout), "--"}
	for i, f := range files {
		base := path.Base(f.path)
		if !filepath.IsLocal(base) || strings.ContainsAny(base, `\:`) {
			return fmt.Errorf("%s: unsupported file name", f.path)
		}
		dir := strconv.Itoa(i)
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, dir, base), f.content, 0o600); err != nil {
			return err
		}
		name := dir + "/" + base
		names[name] = f.path
		args = append(args, name)
	}

	ctx, cancel := context.WithTimeout(ctx, scanBatchTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.binary, args...)
	cmd.Dir = root
	// The scanner gets none of the caller's environment, which may hold keys.
	cmd.Env = []string{"HOME=" + root, "TMPDIR=" + root, "PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8"}
	cmd.WaitDelay = 5 * time.Second
	stdout, runErr := cmd.Output()
	if ctx.Err() != nil {
		return fmt.Errorf("the scanner was stopped: %w", ctx.Err())
	}

	var output opengrepOutput
	if err := json.Unmarshal(stdout, &output); err != nil {
		return errors.Join(errors.New("the scanner gave no readable result"), runErr)
	}
	original := func(name string) (string, bool) {
		found, ok := names[path.Clean(filepath.ToSlash(name))]
		return found, ok
	}
	var failures []error
	for _, result := range output.Results {
		name, ok := original(result.Path)
		if !ok {
			failures = append(failures, fmt.Errorf("the scanner reported an unknown file %q", result.Path))
			continue
		}
		matches[name] = append(matches[name], span{result.Start.Line, result.End.Line})
	}
	// Opengrep exits 0 and lists a file as scanned even when it could not parse
	// it, so its error list is the only sign of a partial read.
	for _, problem := range output.Errors {
		if name, ok := original(problem.Path); ok {
			failures = append(failures, fmt.Errorf("%s could not be fully read by the scanner", name))
			continue
		}
		failures = append(failures, fmt.Errorf("scanner error: %s", strings.TrimSpace(problem.Message)))
	}
	if len(output.SkippedRules) > 0 {
		failures = append(failures, errors.New("the scanner skipped the rule"))
	}
	scanned := make(map[string]bool, len(output.Paths.Scanned))
	for _, name := range output.Paths.Scanned {
		if found, ok := original(name); ok {
			scanned[found] = true
		}
	}
	for _, f := range files {
		if !scanned[f.path] {
			failures = append(failures, fmt.Errorf("%s was not read by the scanner", f.path))
		}
	}
	if runErr != nil && len(failures) == 0 {
		failures = append(failures, fmt.Errorf("the scanner failed: %w", runErr))
	}
	if output.Version != ScannerVersion && len(failures) == 0 {
		failures = append(failures, fmt.Errorf("the scanner reports version %q, expected %s", output.Version, ScannerVersion))
	}
	return errors.Join(failures...)
}
