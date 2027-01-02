// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package rules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRepositoryFiles(t *testing.T) {
	t.Setenv("OCR_HOME", t.TempDir())
	repo, elsewhere := t.TempDir(), t.TempDir()
	write := func(path, text string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(repo, path)); err != nil {
			t.Skip("links are not available:", err)
		}
	}
	write(filepath.Join(repo, "docs/go.md"), "Check errors.")
	write(filepath.Join(repo, "ci/rules/go.md"), "Check errors.")
	project := write(filepath.Join(repo, "config/project.json"),
		`{"exclude":["A/**"],"rules":[{"path":"**/*.go","rule":"docs/linked.md"},{"path":"**/*.js","rule":"docs/gone.md"},{"path":"**/*.ts","rule":"Check types."}]}`)
	link("config", ".opencodereview")
	link("go.md", "docs/linked.md")
	if err := os.Rename(project, filepath.Join(repo, "config/rule.json")); err != nil {
		t.Fatal(err)
	}
	projectFiles := []string{".opencodereview", ".opencodereview/rule.json", "config", "config/rule.json",
		"docs", "docs/go.md", "docs/gone.md", "docs/linked.md"}
	const custom = `{"exclude":["b/**"],"rules":[{"path":"**/*.go","rule":"rules/go.md"}]}`
	customFiles := []string{"ci", "ci/custom.json", "ci/rules", "ci/rules/go.md"}

	for name, tt := range map[string]struct {
		custom                string
		rules, filter, theirs []string
	}{
		"project rules":                    {"", projectFiles, projectFiles, []string{"a/**"}},
		"custom rules in the repository":   {write(filepath.Join(repo, "ci/custom.json"), custom), slices.Concat(customFiles, projectFiles), customFiles, []string{"b/**"}},
		"custom rules from somewhere else": {write(filepath.Join(elsewhere, "custom.json"), custom), projectFiles, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			resolver, filter, err := NewResolver(repo, tt.custom, ResolverOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := resolver.(*composedResolver).RepositoryFiles(); !slices.Equal(got, tt.rules) {
				t.Errorf("rules come from %q, want %q", got, tt.rules)
			}
			if !slices.Equal(filter.RepositoryFiles, tt.filter) || !slices.Equal(filter.FromRepository, tt.theirs) {
				t.Errorf("filter = %+v, want files %q and patterns %q", filter, tt.filter, tt.theirs)
			}
		})
	}
}

func TestExcludedByRepository(t *testing.T) {
	filter := &FileFilter{Exclude: []string{"gen/**", "docs/**"}, FromRepository: []string{"gen/**", "docs/**"}}
	filter.AddExcludes([]string{"Docs/**", "**/*.pb.go"})
	for path, want := range map[string]bool{
		"gen/A.go":    true,
		"gen/a.pb.go": false,
		"docs/a.go":   false,
		"main.go":     false,
	} {
		if got := filter.ExcludedByRepository(path); got != want {
			t.Errorf("ExcludedByRepository(%q) = %v, want %v", path, got, want)
		}
	}
}
