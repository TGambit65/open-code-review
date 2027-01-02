// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Build writes the question to dir as a Git repository whose last commit is the
// change to review. Nothing in it tells that it is an exam.
func (q *Question) Build(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// An empty template keeps the user's own hooks out.
	if err := git(ctx, dir, "init", "--quiet", "--template="); err != nil {
		return err
	}
	for _, setting := range [][2]string{
		{"core.autocrlf", "false"}, {"commit.gpgsign", "false"}, {"core.hooksPath", ".git/no-hooks"}, {"core.fsmonitor", "false"},
		{"user.name", "Sam Reed"}, {"user.email", "sam@example.com"},
	} {
		if err := git(ctx, dir, "config", setting[0], setting[1]); err != nil {
			return err
		}
	}
	if err := commit(ctx, dir, "Add the first version", nil, q.before); err != nil {
		return err
	}
	return commit(ctx, dir, cmp.Or(q.Message, q.Request, "Update"), q.before, q.after)
}

func commit(ctx context.Context, dir, message string, old, files map[string]string) error {
	for name := range old {
		if _, kept := files[name]; kept {
			continue
		}
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			return err
		}
	}
	for name, content := range files {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			return err
		}
	}
	// Forced, so that an ignore file in the question or the user's own can't
	// drop a file.
	if err := git(ctx, dir, "add", "--all", "--force"); err != nil {
		return err
	}
	return git(ctx, dir, "commit", "--quiet", "--allow-empty", "--message", message)
}

func git(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	// The same commit ids every time, whoever takes the exam.
	cmd.Env = append(withoutGitLocation(os.Environ()), "GIT_AUTHOR_DATE=2026-01-05T09:00:00Z", "GIT_COMMITTER_DATE=2026-01-05T09:00:00Z")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// withoutGitLocation drops the variables that would point Git at another
// repository, as when the exam is started from a hook.
func withoutGitLocation(env []string) []string {
	kept := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(name) {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_PREFIX":
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}
