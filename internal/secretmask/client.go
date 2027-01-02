// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"context"
	"slices"

	"github.com/alibaba/open-code-review/internal/llm"
	"github.com/alibaba/open-code-review/internal/model"
)

// Client masks every request just before the provider client builds it, which is
// the one place all prompts, file contents and tool results pass through.
type Client struct {
	inner  llm.LLMClient
	masker *Masker
}

// Wrap returns a client that hides credentials from the provider behind inner.
func Wrap(inner llm.LLMClient) *Client {
	return &Client{inner: inner, masker: New()}
}

func (c *Client) CompletionsWithCtx(ctx context.Context, request llm.ChatRequest) (*llm.ChatResponse, error) {
	known := c.masker.known()
	masked := c.messages(request.Messages)
	if c.masker.known() != known {
		// A later message gave away a value that an earlier one holds as well.
		masked = c.messages(request.Messages)
	}
	request.Messages = masked
	return c.inner.CompletionsWithCtx(ctx, request)
}

// Restore implements Hider.
func (c *Client) Restore(code string, sources ...string) string {
	return c.masker.Restore(code, sources...)
}

// MaskFile implements Hider.
func (c *Client) MaskFile(file, text string) string { return c.masker.MaskFile(file, text) }

// MaskQuote implements Hider.
func (c *Client) MaskQuote(file, text string) string { return c.masker.MaskQuote(file, text) }

// Hidden implements Hider.
func (c *Client) Hidden() int { return c.masker.Hidden() }

// Hider is implemented by clients that hide values from the AI.
type Hider interface {
	Restore(code string, sources ...string) string
	MaskFile(file, text string) string
	MaskQuote(file, text string) string
	Hidden() int
}

// RestoreCode undoes masking in code the AI quoted, when client masks at all.
func RestoreCode(client llm.LLMClient, code string, sources ...string) string {
	if hider, ok := client.(Hider); ok {
		return hider.Restore(code, sources...)
	}
	return code
}

// HideFile masks text from file before it goes into a prompt in another form,
// such as JSON, in which the file's own lines can no longer be told apart.
func HideFile(client llm.LLMClient, file, text string) string {
	if hider, ok := client.(Hider); ok {
		return hider.MaskFile(file, text)
	}
	return text
}

// UnclearLines returns the lines of text, counted from 0, where client hides a
// value from the AI that could also be code. No rule can always tell the two
// apart, so a person has to look at these. Both file and text have to be as the
// prompt shows them, since an escape can change what is hidden.
func UnclearLines(client llm.LLMClient, file, text string) []int {
	if _, ok := client.(Hider); !ok {
		return nil
	}
	return New().unclearLines(file, text)
}

// HideQuote masks code that a finding quotes from file. RestoreCode put the
// real values back into it, and a prompt about the finding must not send them.
func HideQuote(client llm.LLMClient, file, code string) string {
	if hider, ok := client.(Hider); ok {
		return hider.MaskQuote(file, code)
	}
	return code
}

// HideQuotes is HideQuote for the code in every comment. The comments passed in
// are not changed.
func HideQuotes(client llm.LLMClient, comments []model.LlmComment) []model.LlmComment {
	hidden := slices.Clone(comments)
	for i := range hidden {
		comment := &hidden[i]
		comment.ExistingCode = HideQuote(client, comment.Path, comment.ExistingCode)
		comment.SuggestionCode = HideQuote(client, comment.Path, comment.SuggestionCode)
	}
	return hidden
}

// Hidden counts the values client has hidden so far.
func Hidden(client llm.LLMClient) int {
	if hider, ok := client.(Hider); ok {
		return hider.Hidden()
	}
	return 0
}

// messages copies what it changes: callers keep their history and the session
// record keeps what the review actually saw on disk.
func (c *Client) messages(original []llm.Message) []llm.Message {
	masked := slices.Clone(original)
	for i := range masked {
		message := &masked[i]
		switch content := message.Content.(type) {
		case string:
			message.Content = c.masker.Mask(content)
		case []llm.ContentBlock:
			message.Content = c.blocks(content)
		}
		if len(message.ToolCalls) == 0 {
			continue
		}
		message.ToolCalls = slices.Clone(message.ToolCalls)
		for j := range message.ToolCalls {
			function := &message.ToolCalls[j].Function
			function.Arguments = c.masker.Mask(function.Arguments)
		}
	}
	return masked
}

func (c *Client) blocks(original []llm.ContentBlock) []llm.ContentBlock {
	masked := slices.Clone(original)
	for i := range masked {
		masked[i].Text = c.masker.Mask(masked[i].Text)
		masked[i].Content = c.blocks(masked[i].Content)
	}
	return masked
}
