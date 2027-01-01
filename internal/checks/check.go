// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

// Package checks runs coded checks: rules that find a known mistake the same
// way every time, without an LLM. It only ever reads the code under review and
// never executes it.
package checks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"go.yaml.in/yaml/v4"
)

// Dir is where a repository keeps its checks, one directory per check.
const Dir = ".opencodereview/checks"

const (
	definitionFile = "check.json"
	ruleFile       = "rule.yaml"
	catchDir       = "testdata/catch/"
	ignoreDir      = "testdata/ignore/"
)

// Kind says how a check looks for its mistake.
type Kind string

const (
	KindPattern      Kind = "pattern"       // an Opengrep rule in rule.yaml
	KindRequiredText Kind = "required_text" // text that every matching file must contain
)

type definition struct {
	Kind        Kind     `json:"kind"`
	Message     string   `json:"message"`
	Paths       []string `json:"paths"`
	Exclude     []string `json:"exclude"`
	Required    []string `json:"required"`
	WithinLines int      `json:"within_lines"`
}

// Check is one loaded check. Version is a digest of its definition, so a result
// can be tied to the exact rule that produced it.
type Check struct {
	ID      string
	Version string
	definition
	rule     []byte
	required []*regexp.Regexp
	catch    []file
	ignore   []file
}

type file struct {
	path    string
	content []byte
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// parseChecks builds checks from files whose paths are relative to Dir. A
// malformed check is an error rather than being dropped, because a check that
// silently disappears looks the same as a clean result.
func parseChecks(files []file) ([]Check, error) {
	byID := map[string][]file{}
	for _, f := range files {
		id, rest, ok := strings.Cut(f.path, "/")
		if !ok {
			return nil, fmt.Errorf("%s/%s does not belong to a check directory", Dir, f.path)
		}
		byID[id] = append(byID[id], file{path: rest, content: f.content})
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	checks := make([]Check, 0, len(ids))
	for _, id := range ids {
		check, err := parseCheck(id, byID[id])
		if err != nil {
			return nil, fmt.Errorf("check %q: %w", id, err)
		}
		checks = append(checks, check)
	}
	return checks, nil
}

func parseCheck(id string, files []file) (Check, error) {
	check := Check{ID: id}
	if !idPattern.MatchString(id) {
		return check, errors.New("the directory name may only use lowercase letters, digits and hyphens")
	}
	var raw []byte
	for _, f := range files {
		switch {
		case f.path == definitionFile:
			raw = f.content
		case f.path == ruleFile:
			check.rule = f.content
		case strings.HasPrefix(f.path, catchDir):
			check.catch = append(check.catch, file{strings.TrimPrefix(f.path, catchDir), f.content})
		case strings.HasPrefix(f.path, ignoreDir):
			check.ignore = append(check.ignore, file{strings.TrimPrefix(f.path, ignoreDir), f.content})
		default:
			return check, fmt.Errorf("unexpected file %s", f.path)
		}
	}
	if raw == nil {
		return check, fmt.Errorf("%s is missing", definitionFile)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&check.definition); err != nil {
		return check, fmt.Errorf("%s: %w", definitionFile, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return check, fmt.Errorf("%s: content after the JSON object", definitionFile)
	}
	if err := check.validate(); err != nil {
		return check, err
	}
	digest := sha256.New()
	fmt.Fprintf(digest, "%d:", len(raw))
	digest.Write(raw)
	digest.Write(check.rule)
	check.Version = hex.EncodeToString(digest.Sum(nil))[:12]
	return check, nil
}

func (c *Check) validate() error {
	if strings.TrimSpace(c.Message) == "" {
		return errors.New("message is empty")
	}
	if len(c.Paths) == 0 {
		return errors.New("paths is empty")
	}
	for _, pattern := range slices.Concat(c.Paths, c.Exclude) {
		if !doublestar.ValidatePattern(pattern) {
			return fmt.Errorf("invalid path pattern %q", pattern)
		}
	}
	switch c.Kind {
	case KindPattern:
		if len(bytes.TrimSpace(c.rule)) == 0 {
			return fmt.Errorf("a %s check needs %s", KindPattern, ruleFile)
		}
		if len(c.Required) > 0 || c.WithinLines != 0 {
			return fmt.Errorf("required and within_lines do not apply to a %s check", KindPattern)
		}
		if err := validateRule(c.rule); err != nil {
			return fmt.Errorf("%s: %w", ruleFile, err)
		}
	case KindRequiredText:
		if c.rule != nil {
			return fmt.Errorf("%s does not apply to a %s check", ruleFile, KindRequiredText)
		}
		if len(c.Required) == 0 {
			return errors.New("required is empty")
		}
		if c.WithinLines < 0 {
			return errors.New("within_lines is negative")
		}
		for _, expression := range c.Required {
			compiled, err := regexp.Compile(expression)
			if err != nil {
				return fmt.Errorf("required: %w", err)
			}
			c.required = append(c.required, compiled)
		}
	default:
		return fmt.Errorf("unknown kind %q: use %q or %q", c.Kind, KindPattern, KindRequiredText)
	}
	return nil
}

// validateRule refuses Opengrep's own path filters. The scanner sees numbered
// copies of the files, so a filter would be compared with the wrong paths.
func validateRule(rule []byte) error {
	var parsed struct {
		Rules []map[string]any `yaml:"rules"`
	}
	if err := yaml.Unmarshal(rule, &parsed); err != nil {
		return err
	}
	for _, r := range parsed.Rules {
		if _, ok := r["paths"]; ok {
			return fmt.Errorf("rule %q uses paths: set paths and exclude in %s instead", r["id"], definitionFile)
		}
	}
	return nil
}

func (c *Check) covers(name string) bool {
	matches := func(pattern string) bool { return doublestar.MatchUnvalidated(pattern, path.Clean(name)) }
	return slices.ContainsFunc(c.Paths, matches) && !slices.ContainsFunc(c.Exclude, matches)
}

// missingText returns the required expressions that are missing from the part of
// content the check looks at.
func (c *Check) missingText(content []byte) []*regexp.Regexp {
	head := content
	if c.WithinLines > 0 {
		end := 0
		for range c.WithinLines {
			next := bytes.IndexByte(content[end:], '\n')
			if next < 0 {
				end = len(content)
				break
			}
			end += next + 1
		}
		head = content[:end]
	}
	var missing []*regexp.Regexp
	for _, expression := range c.required {
		if !expression.Match(head) {
			missing = append(missing, expression)
		}
	}
	return missing
}
