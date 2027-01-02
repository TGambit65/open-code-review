// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package exam

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/alibaba/open-code-review/internal/filerecord"
)

// Program is an ocr binary that reviews. It can be another build than the one
// giving the exam, which is how two versions are compared.
type Program struct {
	Path string
	Args []string // extra options for every review
}

// Identify returns the program's own description and the digest of its file.
func (p Program) Identify(ctx context.Context) (name, digest string, err error) {
	out, err := exec.CommandContext(ctx, p.Path, "version").Output()
	if err != nil {
		return "", "", fmt.Errorf("ask %s for its version: %w", p.Path, err)
	}
	name, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
	file, err := os.Open(p.Path)
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", "", err
	}
	return strings.TrimSpace(name), hex.EncodeToString(hash.Sum(nil)), nil
}

// output is the part of the review's JSON that the exam needs.
type output struct {
	Status   string    `json:"status"`
	Message  string    `json:"message"`
	Comments []Finding `json:"comments"`
	LLM      struct {
		Model string `json:"model"`
	} `json:"llm"`
	Summary struct {
		TotalTokens int64 `json:"total_tokens"`
	} `json:"summary"`
	// Files is missing from builds that keep no record of every file.
	Files *struct {
		Files []struct {
			Path   string           `json:"path"`
			State  filerecord.State `json:"state"`
			Reason string           `json:"reason"`
		} `json:"files"`
	} `json:"files"`
	Retries struct {
		Requests []struct {
			Outcome  string `json:"outcome"`
			Attempts []struct {
				ErrorClass string `json:"error_class"`
				StatusCode int    `json:"status_code"`
			} `json:"attempts"`
		} `json:"requests"`
	} `json:"retry_report"`
}

// failedRequest describes the AI request that was given up on, if any. A review
// can end well without it, but it then saw less than it should have.
func (o output) failedRequest() error {
	class, status := "", 0
	for _, request := range o.Retries.Requests {
		if request.Outcome != "failed" || len(request.Attempts) == 0 {
			continue
		}
		last := request.Attempts[len(request.Attempts)-1]
		if class == "" || last.ErrorClass == limited {
			class, status = cmp.Or(last.ErrorClass, "error"), last.StatusCode
		}
	}
	switch {
	case class == "":
		return nil
	case class == limited:
		return fmt.Errorf("%w (HTTP %d)", ErrLimited, status)
	case status > 0:
		return fmt.Errorf("a request to the AI service failed: %s (HTTP %d)", class, status)
	default:
		return fmt.Errorf("a request to the AI service failed: %s", class)
	}
}

// limited is the error class of a request the AI service turned down for having
// had too many.
const limited = "rate_limited"

// ErrLimited means the AI service won't take more for now.
var ErrLimited = errors.New("the AI service's usage limit was reached")

// Review runs the program on the last commit of dir.
func (p Program) Review(ctx context.Context, dir string, q *Question) (Answer, error) {
	args := []string{"review", "--repo", dir, "--commit", "HEAD", "--format", "json", "--audience", "agent"}
	if q.Request != "" {
		args = append(args, "--background", q.Request)
	}
	cmd := exec.CommandContext(ctx, p.Path, append(args, p.Args...)...)
	cmd.Dir = dir
	cmd.Env = withoutGitLocation(os.Environ())
	cmd.WaitDelay = 10 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()

	var out output
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return Answer{}, errors.New(cmp.Or(lastLine(stderr.String()), lastLine(stdout.String()), fmt.Sprint(runErr)))
	}
	answer := Answer{Comments: out.Comments, NoFileRecord: out.Files == nil, Model: out.LLM.Model, Tokens: out.Summary.TotalTokens}
	if out.Files != nil {
		for _, file := range out.Files.Files {
			// A review with only a hidden value left to check still ran to its end.
			if file.State == filerecord.PartlyReviewed && file.Reason != filerecord.ReasonHiddenValue {
				answer.CutShort++
			}
			if slices.Contains([]filerecord.State{filerecord.Missed, filerecord.LeftOut, filerecord.CodeOnly}, file.State) {
				answer.NotRead = append(answer.NotRead, file.Path)
			}
		}
	}
	if err := out.failedRequest(); err != nil {
		return answer, err
	}
	// A skipped review looked at nothing, so its silence is no answer.
	if runErr == nil && slices.Contains([]string{"complete", "success"}, out.Status) {
		return answer, nil
	}
	return answer, errors.New(cmp.Or(out.Message, lastLine(stderr.String()), fmt.Sprintf("the review ended as %q", out.Status)))
}

func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
