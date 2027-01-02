// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/alibaba/open-code-review/internal/llm"
)

// Every prompt, file and tool result must reach the AI with its credentials
// hidden, and a finding about one must still point at the real line.
func TestSecretsStayOnTheComputer(t *testing.T) {
	const key, password, token = "q9W8e7R6t5Y4u3I2o1P0", "Tr0ub4dor&3", "zX9cV8bN7mA6sD5fG4hJ"
	for name, args := range map[string][]string{
		"review":   {"--no-filter", "--effort", "low"},
		"analysis": {"--analysis", "--no-filter", "--effort", "low"},
		"scan":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			freshOCRHome(t)
			repo := t.TempDir()
			gitIn(t, repo, "init", "-q")
			commitFile(t, repo, "store.go", "package demo\n\nvar dbPassword = \""+password+"\"\n", "base")
			if err := os.WriteFile(filepath.Join(repo, "client.go"), []byte("package demo\n\nvar apiKey = \""+key+"\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			var mutex sync.Mutex
			sawPlaceholder, asked := false, map[string]bool{}
			startWorkspaceToolModel(t, func(writer http.ResponseWriter, body llm.ChatRequest) {
				mutex.Lock()
				defer mutex.Unlock()
				raw, err := json.Marshal(body)
				if err != nil {
					t.Error(err)
				}
				for _, value := range []string{key, password, strings.ReplaceAll(password, "&", `\u0026`), token} {
					if strings.Contains(string(raw), value) {
						t.Errorf("%q was sent to the AI", value)
					}
				}
				quoted := ""
				for _, message := range body.Messages {
					for line := range strings.Lines(message.ExtractText()) {
						if _, rest, ok := strings.Cut(line, `var apiKey = "`); ok {
							holder, _, _ := strings.Cut(rest, `"`)
							quoted = `var apiKey = \"` + holder + `\"`
							sawPlaceholder = sawPlaceholder || strings.HasPrefix(holder, "[MASKED_SECRET_")
						}
					}
				}
				tools := map[string]bool{}
				for _, def := range body.Tools {
					tools[def.Function.Name] = true
				}
				task := "review"
				if tools["submit_analysis"] {
					task = "analysis"
				}
				switch {
				case len(tools) == 0:
					writer.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{}"},"finish_reason":"stop"}]}`))
				case !asked[task]:
					asked[task] = true
					sendWorkspaceToolCalls(t, writer,
						workspaceToolCall("read", "file_read", `{"file_path":"store.go"}`),
						workspaceToolCall("search", "code_search", `{"search_text":"dbPassword"}`))
				case task == "analysis":
					sendWorkspaceToolCalls(t, writer, workspaceToolCall("done", "submit_analysis", `{"markdown":"Checked."}`))
				case !asked["comment"] && quoted != "":
					asked["comment"] = true
					sendWorkspaceToolCalls(t, writer, workspaceToolCall("comment", "code_comment",
						`{"comments":[{"path":"client.go","content":"A key is hardcoded.","existing_code":"`+quoted+`"}]}`))
				default:
					sendWorkspaceToolCalls(t, writer, workspaceToolCall("done", "task_done", `{}`))
				}
			})

			output := filepath.Join(t.TempDir(), "result.json")
			args = append([]string{"--repo", repo, "--format", "json", "--output", output, "--background", "Deploy with auth_token=\"" + token + "\""}, args...)
			run := runReview
			if name == "scan" {
				run = func(args []string) error {
					opts, err := parseScanFlags(args)
					if err != nil {
						return err
					}
					return executeScan(opts)
				}
				args = append(args, "--path", "client.go")
			}
			progress := captureStderr(t, func() {
				if err := run(args); err != nil {
					t.Error(err)
				}
			})
			if !regexp.MustCompile(`Hid \d+ value\(s\) that look like credentials`).MatchString(progress) {
				t.Errorf("the run does not say how many values it hid:\n%s", progress)
			}
			if !sawPlaceholder {
				t.Error("the AI was not shown a placeholder for the hidden key")
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var result jsonOutput
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Comments) != 1 || result.Comments[0].StartLine != 3 || !strings.Contains(result.Comments[0].ExistingCode, key) {
				t.Errorf("comments = %+v, want one on line 3 quoting the real code", result.Comments)
			}
		})
	}
}

// A finding about a hidden value holds the real one again, because that is what
// the file says. The requests that discuss the finding must not pass it on.
func TestFindingsDoNotSendSecretsBack(t *testing.T) {
	freshOCRHome(t)
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	commitFile(t, repo, "readme.go", "package demo\n", "base")
	const mixed, word = "Tr0ub4dor&3xyz", "correcthorse"
	for name, text := range map[string]string{
		"client.go":       "package demo\n\nvar dbPassword = \"" + mixed + "\"\n",
		"application.yml": "spring:\n  datasource:\n    password: " + word + "\n",
	} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var mutex sync.Mutex
	reported, filtered, laterRounds := map[string]bool{}, 0, 0
	lines := map[string]*regexp.Regexp{
		"client.go":       regexp.MustCompile(`(?m)^\+(var dbPassword = "\[MASKED_SECRET_\d+:password\]")`),
		"application.yml": regexp.MustCompile(`(?m)^\+(    password: \[MASKED_SECRET_\d+:password\])`),
	}
	startWorkspaceToolModel(t, func(writer http.ResponseWriter, body llm.ChatRequest) {
		mutex.Lock()
		defer mutex.Unlock()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Error(err)
		}
		for _, secret := range []string{"Tr0ub4dor", "3xyz", word} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("%q was sent to the AI", secret)
			}
		}
		tools := map[string]bool{}
		for _, def := range body.Tools {
			tools[def.Function.Name] = true
		}
		if tools["approve_all_comments"] {
			filtered++
			sendWorkspaceToolCalls(t, writer, workspaceToolCall("keep", "approve_all_comments", `{}`))
			return
		}
		if !tools["code_comment"] {
			writer.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{}"},"finish_reason":"stop"}]}`))
			return
		}
		if strings.Contains(string(raw), "confirmed in a prior review pass") {
			laterRounds++
		}
		prompt := ""
		for _, message := range body.Messages {
			prompt += message.ExtractText()
		}
		for file, line := range lines {
			if reported[file] || !strings.Contains(prompt, `<file path="`+file+`">`) {
				continue
			}
			match := line.FindStringSubmatch(prompt)
			if match == nil {
				t.Errorf("no placeholder in the prompt for %s", file)
				continue
			}
			reported[file] = true
			arguments, _ := json.Marshal(map[string]any{"comments": []map[string]string{{
				"path": file, "content": "A password is hardcoded in " + file, "existing_code": match[1]}}})
			sendWorkspaceToolCalls(t, writer, workspaceToolCall("comment", "code_comment", string(arguments)))
			return
		}
		sendWorkspaceToolCalls(t, writer, workspaceToolCall("done", "task_done", `{}`))
	})

	output := filepath.Join(t.TempDir(), "result.json")
	if err := runReview([]string{"--repo", repo, "--format", "json", "--output", output, "--effort", "medium"}); err != nil {
		t.Fatal(err)
	}
	if filtered == 0 || laterRounds == 0 {
		t.Errorf("filter requests = %d, later rounds = %d, want both", filtered, laterRounds)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var result jsonOutput
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	for _, comment := range result.Comments {
		if comment.StartLine != 3 || strings.Contains(comment.ExistingCode, "MASKED_SECRET") {
			t.Errorf("comment = %+v, want line 3 and the real code", comment)
		}
	}
	if len(result.Comments) != 2 {
		t.Errorf("got %d comments, want 2", len(result.Comments))
	}
}
