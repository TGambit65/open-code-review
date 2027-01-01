// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package checks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeOpengrep installs a shell script as the scanner and pins its digest.
func fakeOpengrep(t *testing.T, script string) *Opengrep {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script as the scanner")
	}
	content := []byte("#!/bin/sh\n" + script)
	path := filepath.Join(t.TempDir(), "opengrep")
	if err := os.WriteFile(path, content, 0o700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	o := NewOpengrep(path)
	o.digests = map[string]string{runtime.GOOS + "/" + runtime.GOARCH: hex.EncodeToString(digest[:])}
	t.Cleanup(func() { o.Close() })
	return o
}

var twoFiles = []file{{"src/a.go", []byte("a")}, {"src/b.go", []byte("b")}}

func TestOpengrepReadsResults(t *testing.T) {
	o := fakeOpengrep(t, `cat <<'JSON'
{"version":"1.33.1","results":[{"path":"1/b.go","start":{"line":3},"end":{"line":4}}],"errors":[],"paths":{"scanned":["0/a.go","1/b.go"]},"skipped_rules":[]}
JSON`)
	for range 2 {
		matches, err := o.scan(t.Context(), []byte("r"), twoFiles)
		if err != nil {
			t.Fatal(err)
		}
		if got := matches["src/b.go"]; len(got) != 1 || got[0] != (span{3, 4}) || len(matches) != 1 {
			t.Fatalf("matches = %v", matches)
		}
	}
	work := o.workDir
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Errorf("working files were left behind: %v", err)
	}
}

func TestOpengrepHidesTheCallersEnvironment(t *testing.T) {
	t.Setenv("OCR_TEST_SECRET", "leaked")
	o := fakeOpengrep(t, `printf '{"version":"1.33.1","errors":[{"message":"env:%s"}]}' "$OCR_TEST_SECRET"`)
	if _, err := o.scan(t.Context(), nil, twoFiles); err == nil || strings.Contains(err.Error(), "leaked") {
		t.Errorf("error = %v", err)
	}
}

func TestOpengrepNeverCallsAPartialScanComplete(t *testing.T) {
	const scanned = `"paths":{"scanned":["0/a.go","1/b.go"]}`
	tests := []struct{ name, script, want string }{
		{"unparsed file", `echo '{"version":"1.33.1","errors":[{"path":"0/a.go"}],` + scanned + `}'`, "src/a.go could not be fully read"},
		{"bad rule", `echo '{"version":"1.33.1","errors":[{"message":"Rule parse error"}],` + scanned + `}'; exit 2`, "Rule parse error"},
		{"skipped rule", `echo '{"version":"1.33.1","skipped_rules":[{}],` + scanned + `}'`, "skipped the rule"},
		{"unread file", `echo '{"version":"1.33.1","paths":{"scanned":["0/a.go"]}}'`, "src/b.go was not read"},
		{"unknown file", `echo '{"version":"1.33.1","results":[{"path":"9/z.go"}],` + scanned + `}'`, "unknown file"},
		{"wrong version", `echo '{"version":"2.0.0",` + scanned + `}'`, "reports version"},
		{"exit code", `echo '{"version":"1.33.1",` + scanned + `}'; exit 3`, "exit status 3"},
		{"crash", `exit 139`, "no readable result"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := fakeOpengrep(t, tt.script).scan(t.Context(), nil, twoFiles)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestOpengrepStopsWhenCanceled(t *testing.T) {
	o := fakeOpengrep(t, "exec sleep 30")
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := o.scan(ctx, nil, twoFiles); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("error = %v", err)
	}
}

func TestOpengrepRefusesAnUntestedBinary(t *testing.T) {
	o := fakeOpengrep(t, "exit 0")
	o.digests = map[string]string{runtime.GOOS + "/" + runtime.GOARCH: "0000"}
	if _, err := o.scan(t.Context(), nil, twoFiles); err == nil || !strings.Contains(err.Error(), "not the tested Opengrep") {
		t.Errorf("wrong digest: %v", err)
	}
	o.digests = nil
	if _, err := o.scan(t.Context(), nil, twoFiles); err == nil || !strings.Contains(err.Error(), "not been tested on") {
		t.Errorf("unknown platform: %v", err)
	}
	if _, err := o.scan(t.Context(), nil, nil); err != nil {
		t.Errorf("no files need no scanner: %v", err)
	}

	anywhere := map[string]string{runtime.GOOS + "/" + runtime.GOARCH: "0000"}
	t.Setenv("PATH", t.TempDir())
	if _, err := (&Opengrep{digests: anywhere}).scan(t.Context(), nil, twoFiles); err == nil || !strings.Contains(err.Error(), "was not found") {
		t.Errorf("not installed: %v", err)
	}
	if _, err := (&Opengrep{digests: anywhere, path: "/missing/opengrep"}).scan(t.Context(), nil, twoFiles); err == nil {
		t.Error("a missing path must be an error")
	}
}

// TestRealOpengrep runs only where the pinned scanner is supplied, because the
// repository does not download it.
func TestRealOpengrep(t *testing.T) {
	binary := os.Getenv("OCR_TEST_OPENGREP")
	if binary == "" {
		t.Skip("set OCR_TEST_OPENGREP to the pinned Opengrep binary")
	}
	rule := []byte("rules:\n  - id: r\n    languages: [go]\n    severity: ERROR\n    message: m\n    pattern: bug(...)\n")
	const hit = "package p\n\nfunc f() { bug() } // nosemgrep\n"
	o := NewOpengrep(binary)
	defer o.Close()

	matches, err := o.scan(t.Context(), rule, []file{
		{"node_modules/x_test.go", []byte(hit)},
		{".semgrepignore/-a b.go", []byte(hit)},
		{"big.go", []byte(hit + "// " + strings.Repeat("padding ", 200_000))},
		{"clean.go", []byte("package p\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 3 {
		t.Errorf("matches = %v, want the three files with the mistake", matches)
	}
	if _, err := o.scan(t.Context(), rule, []file{{"broken.go", []byte("func (((\nbug()\n")}}); err == nil {
		t.Error("a file that cannot be parsed must not pass")
	}
	if _, err := o.scan(t.Context(), rule, []file{{"notes.md", []byte("bug()")}}); err == nil {
		t.Error("a file in another language must not pass")
	}

	checks, err := LoadDir(filepath.Join("..", "..", filepath.FromSlash(Dir)))
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range Test(t.Context(), checks, o) {
		if len(result.Failures) > 0 {
			t.Errorf("%s: %q", result.ID, result.Failures)
		}
	}
}

// TestRealOpengrepFindsAnUnwrappedRefWrite removes an effect around a line that
// itself stays the same.
func TestRealOpengrepFindsAnUnwrappedRefWrite(t *testing.T) {
	binary := os.Getenv("OCR_TEST_OPENGREP")
	if binary == "" {
		t.Skip("set OCR_TEST_OPENGREP to the pinned Opengrep binary")
	}
	const before = "export function A({ v }: P) {\n  const r = useRef<number>(0);\n  useEffect(() => {\n  log(1);\n  log(2);\n  r.current = v;\n  log(3);\n  log(4);\n  });\n  return null;\n}\n"
	r := newRepo(t)
	r.write("a.tsx", before)
	r.write("dist/b.tsx", strings.NewReplacer("  useEffect(() => {\n", "", "  });\n", "").Replace(before))
	r.commit()
	r.write("a.tsx", strings.NewReplacer("  useEffect(() => {\n", "", "  });\n", "").Replace(before))
	r.git("mv", "dist/b.tsx", "b.tsx")
	commit := r.commit()

	o := NewOpengrep(binary)
	defer o.Close()
	checksDir := filepath.Join("..", "..", filepath.FromSlash(Dir))
	report := Run(t.Context(), Options{RepoDir: r.dir, Commit: commit, ChecksDir: checksDir}, o)
	var got []string
	for _, f := range report.Findings {
		if f.Check == "react-ref-write-during-render" {
			got = append(got, f.Path)
		}
	}
	if !slices.Equal(got, []string{"a.tsx", "b.tsx"}) {
		t.Errorf("findings = %q, report %+v", got, report)
	}
}
