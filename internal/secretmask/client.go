// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"context"
	"slices"

	"github.com/alibaba/open-code-review/internal/llm"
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
	request.Messages = c.messages(request.Messages)
	return c.inner.CompletionsWithCtx(ctx, request)
}

// Restore implements Restorer.
func (c *Client) Restore(code string, sources ...string) string {
	return c.masker.Restore(code, sources...)
}

// Restorer is implemented by clients that hide values from the AI.
type Restorer interface {
	Restore(code string, sources ...string) string
}

// RestoreCode undoes masking in code the AI quoted, when client masks at all.
func RestoreCode(client llm.LLMClient, code string, sources ...string) string {
	if restorer, ok := client.(Restorer); ok {
		return restorer.Restore(code, sources...)
	}
	return code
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
