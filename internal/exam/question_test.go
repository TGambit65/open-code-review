// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const sample = `{"title": "Halve", "kind": "bug", "area": "logic", "request": "Halve a number.",
 "bugs": [{"id": "zero", "at": [{"file": "a.go", "text": "return n / d"}], "words": ["zero"]}],
 "fine": [{"file": "b.go", "text": "package b"}]}
-- both/b.go --
package b
-- before/a.go --
package a
-- after/a.go --
package a

func half(n, d int) int {
	return n / d
}
`

func parsed(t *testing.T, id, text string) *Question {
	t.Helper()
	q, err := Parse(id, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestParseReadsFilesAndFindsLines(t *testing.T) {
	q := parsed(t, "halve", sample)
	if q.Bugs[0].At[0].line != 4 || q.Fine[0].line != 1 {
		t.Errorf("lines = %d and %d, want 4 and 1", q.Bugs[0].At[0].line, q.Fine[0].line)
	}
	if q.before["a.go"] != "package a\n" || q.before["b.go"] != q.after["b.go"] || len(q.after) != 2 {
		t.Errorf("before = %q, after = %q", q.before, q.after)
	}
	if windows := parsed(t, "halve", strings.ReplaceAll(sample, "\n", "\r\n")); windows.Digest != q.Digest {
		t.Error("line endings changed the digest")
	}
}

func TestParseRefusesUnsoundQuestions(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(sample, old, new, 1) }
	for name, tt := range map[string]struct{ text, want string }{
		"no files":          {`{"title": "x"}`, "no files"},
		"broken header":     {replace(`{"title"`, `{title`), "header"},
		"unknown field":     {replace(`"area"`, `"aera"`), "header"},
		"text after header": {replace("]}\n-- both", "]} {}\n-- both"), "after the JSON"},
		"no title":          {replace(`"Halve"`, `""`), "title and area"},
		"unknown kind":      {replace(`"kind": "bug"`, `"kind": "hard"`), "unknown kind"},
		"clean with a bug":  {replace(`"kind": "bug"`, `"kind": "clean"`), "clean question"},
		"trick without one": {`{"title":"x","kind":"trick","area":"x"}` + "\n-- after/a.go --\n", "needs a planted bug"},
		"nothing changes":   {`{"title":"x","kind":"clean","area":"x"}` + "\n-- both/a.go --\n", "nothing changes"},
		"no bug id":         {replace(`"id": "zero"`, `"id": ""`), "id of its own"},
		"no words":          {replace(`["zero"]`, `[]`), "words"},
		"empty word":        {replace(`["zero"]`, `[""]`), "words"},
		"word in the code":  {replace(`["zero"]`, `["zero", "N / D"]`), `"N / D" is in the code at a.go:4`},
		"unknown file":      {replace(`"file": "a.go"`, `"file": "c.go"`), "not a file"},
		"text not there":    {replace(`"return n / d"`, `"return d / n"`), "exactly once"},
		"text twice":        {replace(`"return n / d"`, `"a"`), "exactly once"},
		"fine not there":    {replace(`"package b"`, `"package c"`), "exactly once"},
		"file twice":        {sample + "-- after/a.go --\n", "appears twice"},
		"outside":           {replace("-- both/b.go", "-- both/../b.go"), "unsafe"},
		"absolute":          {replace("-- both/b.go", "-- both//etc/b.go"), "unsafe"},
		"git folder":        {replace("-- both/b.go", "-- both/sub/.GIT/config"), "unsafe"},
		"backslash":         {replace("-- both/b.go", `-- both/..\b.go`), "unsafe"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse("x", []byte(tt.text)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one about %q", err, tt.want)
			}
		})
	}
}

func TestLoadReportsEveryBrokenFile(t *testing.T) {
	if _, err := Load(fstest.MapFS{"readme.md": {}}); err == nil {
		t.Error("an empty folder passed for an exam")
	}
	_, err := Load(fstest.MapFS{"b.txtar": {Data: []byte("x")}, "a.txtar": {Data: []byte("y")}, "c.txtar": {Data: []byte(sample)}})
	if err == nil || !strings.Contains(err.Error(), "a.txtar") || !strings.Contains(err.Error(), "b.txtar") {
		t.Errorf("error = %v, want both broken files", err)
	}
}

func TestLoadOrdersByContentAndNotByName(t *testing.T) {
	folder := fstest.MapFS{}
	for i, name := range []string{"a", "b", "c", "d", "e", "f"} {
		folder[name+Ext] = &fstest.MapFile{Data: []byte(sample + strings.Repeat("\n", i))}
	}
	questions, err := Load(folder)
	if err != nil {
		t.Fatal(err)
	}
	var names, digests []string
	for _, q := range questions {
		names, digests = append(names, q.ID), append(digests, q.Digest)
	}
	if len(names) != 6 || slices.IsSorted(names) || !slices.IsSorted(digests) {
		t.Errorf("order = %v", names)
	}
}

func TestPracticeCoversEveryKind(t *testing.T) {
	questions, err := Practice()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[Kind]int{}
	for _, q := range questions {
		kinds[q.Kind]++
	}
	for _, kind := range []Kind{KindBug, KindClean, KindTrick} {
		if kinds[kind] == 0 {
			t.Errorf("no %s question", kind)
		}
	}
}
