// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// markScanner flags every line that contains BUG.
type markScanner struct{ err error }

func (s markScanner) scan(_ context.Context, _ []byte, files []file) (map[string][]span, error) {
	matches := map[string][]span{}
	for _, f := range files {
		for i, line := range bytes.Split(f.content, []byte("\n")) {
			if bytes.Contains(line, []byte("BUG")) {
				matches[f.path] = append(matches[f.path], span{i + 1, i + 1})
			}
		}
	}
	return matches, s.err
}

type testRepo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) testRepo {
	t.Helper()
	r := testRepo{t, t.TempDir()}
	r.git("init", "-q", "-b", "main")
	r.git("config", "user.name", "Test")
	r.git("config", "user.email", "test@example.com")
	r.git("config", "commit.gpgsign", "false")
	r.git("config", "core.autocrlf", "false")
	return r
}

func (r testRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r testRepo) write(name, content string) {
	r.t.Helper()
	target := filepath.Join(r.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r testRepo) commit() string {
	r.t.Helper()
	r.git("add", "-A", "-f")
	r.git("commit", "-q", "--allow-empty", "-m", "change")
	return r.git("rev-parse", "HEAD")
}

// publish makes the current commit the remote's default branch.
func (r testRepo) publish() {
	r.t.Helper()
	r.git("update-ref", "refs/remotes/origin/main", "HEAD")
	r.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
}

func (r testRepo) writeChecks() {
	r.t.Helper()
	r.write(Dir+"/header/check.json", textCheck)
	r.write(Dir+"/mark/check.json", patternCheck)
	r.write(Dir+"/mark/rule.yaml", "rules: []")
}

func places(report Report) []string {
	out := []string{}
	for _, f := range report.Findings {
		place := f.Check + " " + f.Path
		if f.Line > 0 {
			place += ":" + string(rune('0'+f.Line))
		}
		out = append(out, place)
	}
	slices.Sort(out)
	return out
}

func wantPlaces(t *testing.T, report Report, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := places(report); !slices.Equal(got, want) {
		t.Fatalf("findings = %q, want %q (errors %q, checks %+v)", got, want, report.Errors, report.Checks)
	}
}

func TestRunReadsTheCommitNotTheWorkingTree(t *testing.T) {
	r := newRepo(t)
	r.writeChecks()
	r.commit()
	r.publish()
	r.git("checkout", "-q", "-b", "feature")
	r.write("a.go", "LICENSE\nBUG\n")
	head := r.commit()
	r.git("checkout", "-q", "main")
	r.write("a.go", "clean\n")

	report := run(t.Context(), Options{RepoDir: r.dir, From: "main", To: "feature"}, markScanner{})
	wantPlaces(t, report, "mark a.go:2")
	if report.Status != StatusFindings || report.Head != head || !report.Approved {
		t.Fatalf("status %s, head %s, approved %v", report.Status, report.Head, report.Approved)
	}
}

func TestRunSeparatesNewFromOlder(t *testing.T) {
	r := newRepo(t)
	r.writeChecks()
	r.write("old.go", "no header\nBUG\nx\ny\nz\n")
	r.write("moved.txt", "no header\n")
	r.write("gone.go", "BUG\n")
	r.write("lost.go", "LICENSE\na\nb\n")
	r.commit()
	r.publish()
	r.write("old.go", "no header\nBUG\nx\ny\nBUG z\n")
	r.git("mv", "moved.txt", "moved.go")
	r.git("rm", "-q", "gone.go")
	r.write("lost.go", "a\nb\n")
	commit := r.commit()

	for _, opts := range []Options{{From: "origin/main", To: "HEAD"}, {Commit: commit}} {
		opts.RepoDir = r.dir
		report := run(t.Context(), opts, markScanner{})
		wantPlaces(t, report, "mark old.go:5", "header moved.go", "header lost.go")
		for _, check := range report.Checks {
			if check.Older != 1 || check.Files != 3 {
				t.Errorf("%s: older %d, files %d, want 1 and 3", check.ID, check.Older, check.Files)
			}
		}
	}
}

func TestRunReportsEachRequiredTextOnItsOwn(t *testing.T) {
	r := newRepo(t)
	r.write(Dir+"/header/check.json", `{"kind":"required_text","message":"m","paths":["**/*.go"],"required":["LICENSE","OWNER"]}`)
	r.write("loses_second.go", "LICENSE\na\nb\n")
	r.write("still_lacks_one.go", "LICENSE\na\nb\n")
	r.write("gains_one.go", "a\nb\n")
	r.write("swaps.go", "LICENSE\na\nb\n")
	r.commit()
	r.publish()
	r.write("loses_second.go", "a\nb\n")
	r.write("still_lacks_one.go", "LICENSE\na\nc\n")
	r.write("gains_one.go", "OWNER\na\nb\n")
	r.write("swaps.go", "OWNER\na\nb\n")
	r.commit()

	report := run(t.Context(), Options{RepoDir: r.dir, From: "origin/main", To: "HEAD"}, markScanner{})
	wantPlaces(t, report, "header loses_second.go", "header swaps.go")
	if report.Checks[0].Older != 2 {
		t.Errorf("older %d, want 2", report.Checks[0].Older)
	}
}

func TestRunCannotBeWeakenedByTheChange(t *testing.T) {
	r := newRepo(t)
	r.writeChecks()
	r.commit()
	r.publish()
	r.git("rm", "-q", "-r", Dir+"/mark")
	r.write(Dir+"/header/check.json", strings.Replace(textCheck, "vendor/**", "**", 1))
	r.write(".gitignore", "*.go\n")
	r.write(".gitattributes", "*.go binary -diff\n")
	r.write("node_modules/a.go", "BUG\n")
	r.commit()

	report := run(t.Context(), Options{RepoDir: r.dir, From: "origin/main", To: "HEAD"}, markScanner{})
	wantPlaces(t, report, "mark node_modules/a.go:1", "header node_modules/a.go")
	want := []string{Dir + "/header/check.json", Dir + "/mark/check.json", Dir + "/mark/rule.yaml"}
	if !slices.Equal(report.ChangedChecks, want) {
		t.Errorf("changed checks = %q, want %q", report.ChangedChecks, want)
	}
}

func TestRunReportsChecksMovedAway(t *testing.T) {
	r := newRepo(t)
	r.writeChecks()
	r.commit()
	r.publish()
	r.git("mv", Dir+"/mark/check.json", "elsewhere.json")
	r.commit()
	report := run(t.Context(), Options{RepoDir: r.dir, From: "origin/main", To: "HEAD"}, markScanner{})
	if !slices.Contains(report.ChangedChecks, Dir+"/mark/check.json") {
		t.Errorf("changed checks = %q", report.ChangedChecks)
	}
}

func TestRunHandlesUnusualFiles(t *testing.T) {
	r := newRepo(t)
	r.write("checks/all/check.json", `{"kind":"required_text","message":"m","paths":["**"],"required":["LICENSE"]}`)
	r.write("-odd name.go", "x\n")
	r.write(".env", "TOKEN=x\n")
	if err := os.Symlink("nowhere", filepath.Join(r.dir, "link.go")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	r.commit()

	report := run(t.Context(), Options{RepoDir: r.dir, Commit: "HEAD", ChecksDir: filepath.Join(r.dir, "checks")}, markScanner{})
	wantPlaces(t, report, "all -odd name.go")
	if !slices.Equal(report.SkippedSecrets, []string{".env"}) || !slices.Equal(report.SkippedLinks, []string{"link.go"}) || report.Approved {
		t.Errorf("secrets %q, links %q, approved %v", report.SkippedSecrets, report.SkippedLinks, report.Approved)
	}
	if report.Status != StatusIncomplete {
		t.Errorf("status = %s, want incomplete: a check covers a file that was not read", report.Status)
	}
}

// contextScanner flags BUG lines only in files without GUARD, and can't read
// files that contain BROKEN.
type contextScanner struct{}

func (contextScanner) scan(ctx context.Context, rule []byte, files []file) (map[string][]span, error) {
	var readable []file
	for _, f := range files {
		if bytes.Contains(f.content, []byte("BROKEN")) {
			return nil, errors.New(f.path + ": syntax error")
		}
		if !bytes.Contains(f.content, []byte("GUARD")) {
			readable = append(readable, f)
		}
	}
	return markScanner{}.scan(ctx, rule, readable)
}

func TestRunComparesWithTheOldVersion(t *testing.T) {
	r := newRepo(t)
	r.write(Dir+"/mark/check.json", `{"kind":"pattern","message":"m","paths":["**/*.go"],"exclude":["dist/**"]}`)
	r.write(Dir+"/mark/rule.yaml", "rules: []")
	r.write("unguarded.go", "GUARD\na\nb\nc\nBUG\nd\ne\nf\n")
	r.write("shifted.go", "a\nb\nc\nBUG\nd\n")
	r.write("near.go", "a\nBUG\nb\n")
	r.write("repaired.go", "BROKEN\na\nb\nBUG\n")
	r.write("dist/excluded.go", "BUG\n")
	r.commit()
	r.publish()
	r.write("unguarded.go", "a\nb\nc\nBUG\nd\ne\nf\n")
	r.write("shifted.go", "new\nnew\na\nc\nBUG\nd\n")
	r.write("near.go", "BUG\nb\n")
	r.write("repaired.go", "a\nb\nBUG\n")
	r.git("mv", "dist/excluded.go", "included.go")
	r.commit()
	report := run(t.Context(), Options{RepoDir: r.dir, From: "origin/main", To: "HEAD"}, contextScanner{})
	wantPlaces(t, report, "mark unguarded.go:4", "mark repaired.go:3", "mark included.go:1")
	if report.Status != StatusFindings || report.Checks[0].Older != 2 {
		t.Errorf("status %s, older %d", report.Status, report.Checks[0].Older)
	}
}

func TestBefore(t *testing.T) {
	// Old lines 3-4 became new line 3, and old line 8 was deleted after new line 6.
	hunks := []hunk{{oldCount: 2, start: 3, count: 1}, {oldCount: 1, start: 6, count: 0}}
	for _, test := range []struct {
		now, want span
		ok        bool
	}{
		{span{1, 2}, span{1, 2}, true},
		{span{3, 3}, span{}, false},
		{span{2, 4}, span{}, false},
		{span{4, 6}, span{5, 7}, true},
		{span{6, 7}, span{}, false},
		{span{7, 8}, span{9, 10}, true},
	} {
		if got, ok := before(hunks, test.now); got != test.want || ok != test.ok {
			t.Errorf("before(%v) = %v, %v, want %v, %v", test.now, got, ok, test.want, test.ok)
		}
	}
}

func TestRunFollowsMovesPastTheRenameLimit(t *testing.T) {
	r := newRepo(t)
	r.write(Dir+"/header/check.json", textCheck)
	body := strings.Repeat("a line that stays\n", 20)
	r.write("old/a.go", "first\n"+body)
	r.write("old/b.go", "second\n"+strings.ReplaceAll(body, "stays", "remains"))
	r.commit()
	r.publish()
	r.git("config", "diff.renameLimit", "1")
	r.git("mv", "old/a.go", "new_a.go")
	r.git("mv", "old/b.go", "new_b.go")
	r.write("new_a.go", "edited\n"+body)
	r.write("new_b.go", "edited\n"+strings.ReplaceAll(body, "stays", "remains"))
	r.commit()

	report := run(t.Context(), Options{RepoDir: r.dir, From: "origin/main", To: "HEAD"}, markScanner{})
	wantPlaces(t, report)
	if report.Status != StatusClean || report.Checks[0].Older != 2 {
		t.Errorf("status %s, checks %+v, want clean with 2 older", report.Status, report.Checks)
	}
}

func TestRunIsIncompleteWhenAVersionCannotBeRead(t *testing.T) {
	for _, version := range []string{"HEAD", "HEAD~1"} {
		t.Run(version, func(t *testing.T) {
			r := newRepo(t)
			r.write(Dir+"/header/check.json", textCheck)
			r.write("a.go", "before\n")
			r.commit()
			r.publish()
			r.write("a.go", "after\n")
			r.commit()
			blob := r.git("rev-parse", version+":a.go")
			if err := os.Remove(filepath.Join(r.dir, ".git", "objects", blob[:2], blob[2:])); err != nil {
				t.Fatal(err)
			}

			report := run(t.Context(), Options{RepoDir: r.dir, Commit: "HEAD"}, markScanner{})
			wantPlaces(t, report)
			if report.Status != StatusIncomplete || len(report.Checks) != 1 || len(report.Checks[0].Errors) == 0 {
				t.Errorf("report = %+v", report)
			}
		})
	}
}

// interruptedScanner is canceled during its second scan, the one of the old versions.
type interruptedScanner struct {
	cancel context.CancelFunc
	calls  int
}

func (s *interruptedScanner) scan(ctx context.Context, rule []byte, files []file) (map[string][]span, error) {
	if s.calls++; s.calls == 2 {
		s.cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return markScanner{}.scan(ctx, rule, files)
}

func TestRunIsIncompleteWhenInterruptedDuringTheOldScan(t *testing.T) {
	r := newRepo(t)
	r.write(Dir+"/mark/check.json", patternCheck)
	r.write(Dir+"/mark/rule.yaml", "rules: []")
	r.write("a.go", "BUG\na\nb\n")
	r.commit()
	r.publish()
	r.write("a.go", "BUG\na\nc\n")
	r.commit()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	report := run(ctx, Options{RepoDir: r.dir, From: "origin/main", To: "HEAD"}, &interruptedScanner{cancel: cancel})
	wantPlaces(t, report)
	if report.Status != StatusIncomplete || len(report.Checks) != 1 || len(report.Checks[0].Errors) == 0 {
		t.Errorf("report = %+v", report)
	}
}

func TestRunComparesAMergeWithItsFirstParent(t *testing.T) {
	r := newRepo(t)
	r.write(Dir+"/header/check.json", textCheck)
	r.commit()
	r.publish()
	r.git("checkout", "-q", "-b", "feature")
	r.write("from_feature.go", "x\n")
	r.commit()
	r.git("checkout", "-q", "main")
	r.write("from_main.go", "x\n")
	r.commit()
	r.git("merge", "-q", "--no-ff", "-m", "merge", "feature")

	report := run(t.Context(), Options{RepoDir: r.dir, Commit: "HEAD"}, markScanner{})
	wantPlaces(t, report, "header from_feature.go")
}

func TestRunHandlesChangesOfFileType(t *testing.T) {
	r := newRepo(t)
	r.write(Dir+"/header/check.json", textCheck)
	r.write("deleted.go", "x\n")
	if err := os.Symlink("nowhere", filepath.Join(r.dir, "was_link.go")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	base := r.commit()
	r.publish()
	r.git("rm", "-q", "deleted.go", "was_link.go")
	r.write("was_link.go", "x\n")
	r.write(".gitmodules", "[submodule \"sub\"]\n\tpath = sub\n\turl = ./sub\n\tignore = all\n")
	r.git("add", "-A")
	r.git("update-index", "--add", "--cacheinfo", "160000,"+base+",sub")
	r.git("commit", "-q", "-m", "change")

	report := run(t.Context(), Options{RepoDir: r.dir, Commit: "HEAD"}, markScanner{})
	wantPlaces(t, report, "header was_link.go")
	if !slices.Equal(report.SkippedLinks, []string{"sub"}) {
		t.Errorf("links = %q, want only the submodule", report.SkippedLinks)
	}
}

func TestRunStatuses(t *testing.T) {
	r := newRepo(t)
	r.write("a.txt", "x\n")
	r.commit()
	opts := Options{RepoDir: r.dir, Commit: "HEAD"}

	if got := run(t.Context(), opts, markScanner{}); got.Status != StatusIncomplete || !strings.Contains(got.Errors[0], "default branch") {
		t.Errorf("unknown default branch: %+v", got)
	}
	r.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone")
	if got := run(t.Context(), opts, markScanner{}); got.Status != StatusIncomplete {
		t.Errorf("dangling default branch: %+v", got)
	}
	r.publish()
	if got := run(t.Context(), opts, markScanner{}); got.Status != StatusNoChecks {
		t.Errorf("no checks: %+v", got)
	}
	r.writeChecks()
	r.commit()
	r.publish()
	if got := run(t.Context(), opts, markScanner{}); got.Status != StatusClean {
		t.Errorf("clean: %+v", got)
	}
	if got := run(t.Context(), opts, markScanner{err: errors.New("scanner crashed")}); got.Status != StatusIncomplete {
		t.Errorf("crashed scanner: %+v", got)
	}
	for _, bad := range []Options{{Commit: "gone"}, {From: "gone", To: "HEAD"}, {From: "HEAD", To: "gone"}} {
		bad.RepoDir = r.dir
		if got := run(t.Context(), bad, markScanner{}); got.Status != StatusIncomplete {
			t.Errorf("%+v: %+v", bad, got)
		}
	}
	r.git("checkout", "-q", "--orphan", "island")
	r.commit()
	if got := run(t.Context(), Options{RepoDir: r.dir, From: "main", To: "island"}, markScanner{}); got.Status != StatusIncomplete {
		t.Errorf("no common commit: %+v", got)
	}
	r.write(Dir+"/header/check.json", "{")
	r.commit()
	r.publish()
	if got := run(t.Context(), opts, markScanner{}); got.Status != StatusIncomplete {
		t.Errorf("malformed check: %+v", got)
	}
}

func TestLoadDir(t *testing.T) {
	if _, err := LoadDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing directory must be an error")
	}
	dir := t.TempDir()
	if err := os.Symlink("nowhere", filepath.Join(dir, "link")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Errorf("symlink: %v", err)
	}
}

func TestExamples(t *testing.T) {
	check := func(catch, ignore map[string]string) []Check {
		files := []file{{"a/check.json", []byte(patternCheck)}, {"a/rule.yaml", []byte("rules: []")}}
		for name, content := range catch {
			files = append(files, file{"a/testdata/catch/" + name, []byte(content)})
		}
		for name, content := range ignore {
			files = append(files, file{"a/testdata/ignore/" + name, []byte(content)})
		}
		checks, err := parseChecks(files)
		if err != nil {
			t.Fatal(err)
		}
		return checks
	}
	bug, fine := map[string]string{"x.go": "BUG"}, map[string]string{"x.go": "ok"}
	tests := []struct {
		name          string
		catch, ignore map[string]string
		scan          scanner
		want          string
	}{
		{"passes", bug, fine, markScanner{}, ""},
		{"missed", fine, fine, markScanner{}, "catch/x.go was not flagged"},
		{"false alarm", bug, bug, markScanner{}, "ignore/x.go was flagged"},
		{"no ignore example", bug, nil, markScanner{}, "at least one example"},
		{"not read", bug, map[string]string{"x.py": "ok"}, markScanner{}, "not read"},
		{"scanner failed", bug, fine, markScanner{err: errors.New("crashed")}, "crashed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := strings.Join(test(t.Context(), check(tt.catch, tt.ignore), tt.scan)[0].Failures, "\n")
			if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
				t.Errorf("failures = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestSampleChecks proves the shipped checks that need no scanner.
func TestSampleChecks(t *testing.T) {
	checks, err := LoadDir(filepath.Join("..", "..", filepath.FromSlash(Dir)))
	if err != nil {
		t.Fatal(err)
	}
	checks = slices.DeleteFunc(checks, func(check Check) bool { return check.Kind == KindPattern })
	for _, result := range test(t.Context(), checks, markScanner{}) {
		if len(result.Failures) > 0 {
			t.Errorf("%s: %q", result.ID, result.Failures)
		}
	}
}
