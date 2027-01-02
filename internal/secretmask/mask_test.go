// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alibaba/open-code-review/internal/llm"
)

// fake builds a credential-shaped value at run time, so that secret scanners
// don't mistake this file for a leak.
func fake(parts ...string) string { return strings.Join(parts, "") }

var (
	fakeGitHub = fake("gh", "p_", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF3gH6")
	fakeAWS    = fake("AK", "IA", "QWERTYUIOPASDFGH")
	fakeStripe = fake("sk", "_live_", "51H8xYzAbCdEfGhIjKlMnOp")
	fakeOpenAI = fake("sk", "-proj-", "a1B2c3D4e5F6g7H8i9J0k1L2")
	fakeJWT    = fake("ey", "JhbGciOiJIUzI1NiJ9", ".ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
	keyBody1   = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
	keyBody2   = "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu"
)

func TestMaskHidesCredentials(t *testing.T) {
	for name, tc := range map[string]struct{ text, value, kind string }{
		"github token":          {"+\treq.Header.Set(\"X\", \"" + fakeGitHub + "\")", fakeGitHub, "github-token"},
		"aws key id":            {"12|id = " + fakeAWS, fakeAWS, "aws-access-key"},
		"stripe key":            {"stripe.Key = \"" + fakeStripe + "\"", fakeStripe, "stripe-key"},
		"openai key":            {"// use " + fakeOpenAI + " for now", fakeOpenAI, "api-key"},
		"jwt":                   {"curl -H 'X: " + fakeJWT + "'", fakeJWT, "jwt"},
		"bearer header":         {"Authorization: Bearer q9W8e7R6t5Y4u3I2o1P0", "q9W8e7R6t5Y4u3I2o1P0", "authorization"},
		"basic header":          {"Authorization: Basic dXNlcjpodW50ZXIy", "dXNlcjpodW50ZXIy", "authorization"},
		"url password":          {"postgres://app:s3cr3tpw@db.internal:5432/app", "s3cr3tpw", "url-password"},
		"go literal":            {"+\tpassword := \"Tr0ub4dor&3\"", "Tr0ub4dor&3", "password"},
		"typed constant":        {"const dbPassword: string = 'Tr0ub4dor&3';", "Tr0ub4dor&3", "password"},
		"json field":            {`{"client_secret": "9f8e7d6c5b4a39281706"}`, "9f8e7d6c5b4a39281706", "secret"},
		"escaped json field":    {`{"existing_code":"apiKey = \"9f8e7d6c5b4a39281706\""}`, "9f8e7d6c5b4a39281706", "key"},
		"env lines inside json": {`{"diff":"+HOST=db\n+DB_PASSWORD=Zx9kQ2mTr7vLpQ8\n+PORT=1"}`, "Zx9kQ2mTr7vLpQ8", "password"},
		"map entry":             {`config["api_key"] = "9f8e7d6c5b4a39281706"`, "9f8e7d6c5b4a39281706", "key"},
		"long letters":          {`signing_secret = "qWeRtYuIoPaSdFgHjKlZxCvB"`, "qWeRtYuIoPaSdFgHjKlZxCvB", "secret"},
		"word password":         {`DB_PASSWORD = "correcthorse"`, "correcthorse", "password"},
		"env line in a diff":    {"+STRIPE_WEBHOOK_SECRET=abcd1234efgh", "abcd1234efgh", "secret"},
		"exported env line":     {"export SESSION_TOKEN=abcd1234efgh\n", "abcd1234efgh", "token"},
		"windows env line":      {"API_KEY=abcd1234efgh\r\nNEXT=1", "abcd1234efgh", "key"},
		"yaml value":            {"  api_key: q9W8e7R6t5Y4u3I2o1P0", "q9W8e7R6t5Y4u3I2o1P0", "key"},
		"compose list":          {"  - DB_PASSWORD=hunter22x", "hunter22x", "password"},
		"private key line":      {"-----BEGIN PRIVATE KEY-----\n" + keyBody1 + "\n-----END PRIVATE KEY-----", keyBody1, "private-key"},
		"private key in diff":   {"+-----BEGIN RSA PRIVATE KEY-----\n+" + keyBody1 + "\n+" + keyBody2 + "\n+-----END RSA PRIVATE KEY-----", keyBody2, "private-key"},
		"private key one line":  {`key = "-----BEGIN PRIVATE KEY-----\n` + keyBody1 + `\n-----END PRIVATE KEY-----"`, keyBody1, "private-key"},
		"middle of a key":       {"41|" + keyBody2 + "\n", keyBody2, "private-key"},
	} {
		t.Run(name, func(t *testing.T) {
			m := New()
			got := m.Mask(tc.text)
			if strings.Contains(got, tc.value) {
				t.Fatalf("value survived: %s", got)
			}
			if !strings.Contains(got, ":"+tc.kind+"]") {
				t.Errorf("kind %q missing: %s", tc.kind, got)
			}
			if strings.Count(got, "\n") != strings.Count(tc.text, "\n") {
				t.Errorf("line count changed: %q", got)
			}
			if restored := m.Restore(got, tc.text); restored != tc.text {
				t.Errorf("Restore = %q, want %q", restored, tc.text)
			}
			if again := m.Mask(got); again != got {
				t.Errorf("masking twice changed the text: %q", again)
			}
		})
	}
}

func TestMaskLeavesOrdinaryCodeAlone(t *testing.T) {
	m := New()
	for _, text := range []string{
		`password := os.Getenv("DB_PASSWORD")`,
		`token = request.headers.get("X-Auth-Token")`,
		`const passwordField = "user.password1"`,
		`secretName: "db-credentials"`,
		`password: "Enter your password"`,
		`api_key = "your-api-key-123"`,
		`api_key = "<api-key-1>"`,
		`api_key: "${API_KEY_2}"`,
		`API_KEY=$OTHER_KEY1`,
		`PASSWORD = "xxxxxxxx1"`,
		`passwordLabel = "Passwort2"`,
		`expressAuthKey = "s3_disable_express_session_auth"`,
		`const credential = "Credential="`,
		`statetokens = tokendefs[statestack[-1]]`,
		`// scheme://[user[:pass]@]host[:port]/path`,
		`https://user:password@host.test/repo`,
		`tokenCount := 12345678`,
		`	token := tokens[index2]`,
		`accessKey: store.keys.primary1,`,
		`https://example.com:8080/path@v2`,
		`git@github.com:acme/app.git`,
		`.sk-loading-indicator-wrapper-large { color: red }`,
		"sha256-" + strings.Repeat("ab12", 16),
		strings.Repeat("0123456789abcdef", 4),
		`github.com/x/y v1.2.3 h1:` + keyBody1[:43] + `=`,
		`if token == "" {`,
		`Basic usage of authorization is described below`,
	} {
		if got := m.Mask(text); got != text {
			t.Errorf("Mask(%q) = %q", text, got)
		}
	}
	if n := len(m.byValue); n != 0 {
		t.Errorf("Count = %d, want 0", n)
	}
}

func TestMaskRepeatsAndSharesPlaceholders(t *testing.T) {
	m := New()
	plain := `use("q9W8e7R6t5Y4u3I2o1P0")`
	if got := m.Mask(plain); got != plain {
		t.Fatalf("nothing marks this as a credential yet: %q", got)
	}
	first := m.Mask(`api_key = "q9W8e7R6t5Y4u3I2o1P0"`)
	if first != `api_key = "[MASKED_SECRET_1:key]"` {
		t.Fatalf("first = %q", first)
	}
	if got := m.Mask(plain); got != `use("[MASKED_SECRET_1:key]")` {
		t.Errorf("a known value must be hidden everywhere, cached text included: %q", got)
	}
	if got := m.Mask(`auth_token = "zX9cV8bN7mA6sD5fG4hJ"`); !strings.Contains(got, "[MASKED_SECRET_2:token]") {
		t.Errorf("second value = %q", got)
	}
	// One value inside another: the longer one is replaced whole.
	long := m.Mask(`secret_key = "q9W8e7R6t5Y4u3I2o1P0-extended-77"`)
	if strings.Contains(long, "extended") {
		t.Errorf("long = %q", long)
	}
	if got := m.Mask(`see "q9W8e7R6t5Y4u3I2o1P0-extended-77"`); strings.Contains(got, "extended") {
		t.Errorf("the longer value must win: %q", got)
	}
}

func TestMaskLeavesAnOrdinaryWordAloneElsewhere(t *testing.T) {
	m := New()
	if got := m.Mask("POSTGRES_PASSWORD=postgres\n"); got != "POSTGRES_PASSWORD=[MASKED_SECRET_1:password]\n" {
		t.Fatalf("password line = %q", got)
	}
	code := `import "example.test/drivers/postgres"`
	if got := m.Mask(code); got != code {
		t.Errorf("a word that is also a password was hidden in code: %q", got)
	}
}

func TestRestoreNeedsTheValueInTheSource(t *testing.T) {
	m := New()
	file := `api_key = "q9W8e7R6t5Y4u3I2o1P0"`
	holder := m.Mask(file)
	if got := m.Restore(holder, "unrelated file"); got != holder {
		t.Errorf("a value from another file was restored: %q", got)
	}
	if got := m.Restore("[MASKED_SECRET_9:key]", file); got != "[MASKED_SECRET_9:key]" {
		t.Errorf("unknown placeholder changed: %q", got)
	}
	if got := m.Restore("no placeholder"); got != "no placeholder" {
		t.Errorf("Restore = %q", got)
	}
}

func TestMaskIsSafeForConcurrentUse(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			value := strings.Repeat(string(rune('a'+i)), 3) + "9f8e7d6c5b4a39281706"
			if got := m.Mask(`api_key = "` + value + `"`); strings.Contains(got, value) {
				t.Errorf("value survived: %s", got)
			}
		})
	}
	wg.Wait()
	if len(m.byValue) != 20 {
		t.Errorf("%d values were hidden, want 20", len(m.byValue))
	}
}

func TestCacheStaysBounded(t *testing.T) {
	m := New()
	m.cacheBytes = maxCachedBytes
	m.Mask("some ordinary text")
	if len(m.cache) != 1 || m.cacheBytes != 0 {
		t.Errorf("cache holds %d entries and %d bytes", len(m.cache), m.cacheBytes)
	}
}

type recordingClient struct{ request llm.ChatRequest }

func (c *recordingClient) CompletionsWithCtx(_ context.Context, request llm.ChatRequest) (*llm.ChatResponse, error) {
	c.request = request
	return &llm.ChatResponse{}, nil
}

func TestClientMasksEveryPartOfARequest(t *testing.T) {
	inner := &recordingClient{}
	client := Wrap(inner)
	line := `password = "Tr0ub4dor&3"`
	call := llm.ToolCall{ID: "1", Function: llm.FunctionCall{Name: "code_comment", Arguments: `{"existing_code":"password = \"Tr0ub4dor&3\""}`}}
	messages := []llm.Message{
		llm.NewTextMessage("user", line),
		{Role: "user", Content: []llm.ContentBlock{{Type: "tool_result", Content: []llm.ContentBlock{{Type: "text", Text: line}}}, {Type: "text", Text: line}}},
		llm.NewToolCallMessage(line, []llm.ToolCall{call}, llm.NativeTurn{}, ""),
		llm.NewToolResultMessage("1", line),
	}
	if _, err := client.CompletionsWithCtx(context.Background(), llm.ChatRequest{Messages: messages}); err != nil {
		t.Fatal(err)
	}
	for i, message := range inner.request.Messages {
		if text := message.ExtractText(); strings.Contains(text, "Tr0ub4dor") || !strings.Contains(text, "[MASKED_SECRET_1:password]") {
			t.Errorf("message %d = %q", i, text)
		}
	}
	if got := inner.request.Messages[2].ToolCalls[0].Function.Arguments; got != `{"existing_code":"password = \"[MASKED_SECRET_1:password]\""}` {
		t.Errorf("arguments = %s", got)
	}
	if messages[0].ExtractText() != line || messages[1].ExtractText() != line+line || messages[2].ToolCalls[0].Function.Arguments != call.Function.Arguments {
		t.Error("the caller's messages were changed")
	}
	early := []llm.Message{llm.NewTextMessage("user", `first "q9W8e7R6t5Y4u3I2o1P0"`), llm.NewTextMessage("user", `api_key = "q9W8e7R6t5Y4u3I2o1P0"`)}
	if _, err := client.CompletionsWithCtx(context.Background(), llm.ChatRequest{Messages: early}); err != nil {
		t.Fatal(err)
	}
	if text := inner.request.Messages[0].ExtractText(); text != `first "[MASKED_SECRET_2:key]"` {
		t.Errorf("a value that a later message gives away was sent in an earlier one: %q", text)
	}
	if got := HideQuote(client, "a.py", line) + HideFile(client, "a.py", line); strings.Contains(got, "Tr0ub4dor") {
		t.Errorf("hidden again = %q", got)
	}
	if got := HideQuote(inner, "a.py", line) + HideFile(inner, "a.py", line); got != line+line {
		t.Errorf("hidden without masking = %q", got)
	}
	if Hidden(client) != 2 || Hidden(inner) != 0 {
		t.Errorf("Hidden = %d and %d, want 2 and 0", Hidden(client), Hidden(inner))
	}
	quoted := `password = "[MASKED_SECRET_1:password]"`
	if got := RestoreCode(client, quoted, line); got != line {
		t.Errorf("RestoreCode = %q", got)
	}
	if got := RestoreCode(inner, quoted, line); got != quoted {
		t.Errorf("RestoreCode without masking = %q", got)
	}
}

func TestUnclearLinesAreThoseThatCouldBeCode(t *testing.T) {
	for _, line := range []string{
		`PASSWORD='b9c8;./other.sh;'x'`,
		`PASSWORD=" other1 "`,
		"PASSWORD='b9c8`other`'x'",
		`curl -u 'a:b9c8;./other.sh;'x'`,
		`mysql -p"b9c8|./other.sh|"x"`,
		`PASSWORD='b9c8&./other.sh&'x'`,
		`PASSWORD='b9c8>other.conf'`,
		`PASSWORD='}else{b9=1}x='`,
		`PASSWORD='b9c8#'; check`,
	} {
		for _, prefix := range []string{"", "+", "-", " ", "12|"} {
			text := prefix + "x='\n" + prefix + line + "\n" + prefix + "done\n"
			if masked := New().MaskFile("setup.sh", text); !strings.Contains(masked, "[MASKED_SECRET_") {
				continue // what the AI sees in full needs no one to check it
			}
			if got := UnclearLines(Wrap(nil), "setup.sh", text); !slices.Equal(got, []int{1}) {
				t.Errorf("UnclearLines(%q) = %v, want the second line", text, got)
			}
			if got := UnclearLines(nil, "setup.sh", text); got != nil {
				t.Errorf("UnclearLines without masking = %v", got)
			}
		}
	}
	for _, line := range []string{
		`PASSWORD='Tr0ub4dor.3xyz'`,
		`api_key = "q9W8e7R6t5Y4u3I2o1P0"`,
		`token: ghp_q9W8e7R6t5Y4u3I2o1P0a9S8d7F6g5H4j3K2`,
		`postgres://app:Tr0ub4dor.3xyz@db/app`,
		"password = \"[MASKED_SECRET_1:password]\"",
		`if ready; then ./other.sh; fi`,
	} {
		if got := UnclearLines(Wrap(nil), "setup.sh", line); got != nil {
			t.Errorf("UnclearLines(%q) = %v, want none", line, got)
		}
	}
}

// Nothing that could be code may be hidden again in a file that gives no reason
// to, since only the file where it was found is reported.
func TestMaskSharesNoValueThatCouldBeCode(t *testing.T) {
	m := New()
	for _, sign := range []string{"&", "|!", "*", "#", ";"} {
		value := "q9W8e7R6" + sign + "t5Y4u3I2o1P0"
		if masked := m.MaskFile("a.py", `password = "`+value+`"`); strings.Contains(masked, value) {
			t.Fatalf("%q was not hidden at all", value)
		}
		if text := `run("` + value + `")`; m.Mask(text) != text {
			t.Errorf("Mask(%q) = %q", text, m.Mask(text))
		}
	}
}

func BenchmarkMaskLargeConversation(b *testing.B) {
	text := strings.Repeat("+\tif err := store.Save(ctx, item); err != nil { return fmt.Errorf(\"save: %w\", err) }\n", 8000)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		New().Mask(text)
	}
}

// A minified file is one long line, and every name in it is looked at.
func TestMaskTimeGrowsWithTheText(t *testing.T) {
	for name, part := range map[string]string{
		"names":         "token=",
		"open quotes":   `password:"a\"b ${api_key:-x <secret>y `,
		"escaped in it": `token=a\u0026`,
	} {
		took := func(size int) time.Duration {
			line := strings.Repeat(part, size/len(part))
			best := time.Hour
			for range 3 {
				start := time.Now()
				New().Mask(line)
				best = min(best, time.Since(start))
			}
			return best
		}
		small, large := took(20<<10), took(160<<10)
		if large > 30*small && large > 500*time.Millisecond {
			t.Errorf("%s: %v for 20 KB, %v for 160 KB", name, small, large)
		}
	}
}
