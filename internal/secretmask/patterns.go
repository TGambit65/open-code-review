// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

// tokenRule recognizes a credential by its own published shape, so it applies
// wherever the text appears. Capture group 1 is the value to hide.
type tokenRule struct {
	kind    string
	hint    string // lowercase substring every match contains; skips the regexp when absent
	pattern *regexp.Regexp
	check   func(string) bool
}

var tokenRules = []tokenRule{
	{kind: "aws-access-key", hint: "a", pattern: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`)},
	{kind: "github-token", hint: "gh", pattern: regexp.MustCompile(`\b(gh[opsur]_[A-Za-z0-9]{36,255})\b`)},
	{kind: "github-token", hint: "github_pat_", pattern: regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{22,255})\b`)},
	{kind: "gitlab-token", hint: "glpat-", pattern: regexp.MustCompile(`\b(glpat-[A-Za-z0-9_.-]{20,})`)},
	{kind: "slack-token", hint: "xox", pattern: regexp.MustCompile(`\b(xox[abceoprs]-[A-Za-z0-9-]{10,})`)},
	{kind: "slack-token", hint: "xapp-", pattern: regexp.MustCompile(`\b(xapp-\d-[A-Za-z0-9-]{10,})`)},
	{kind: "slack-webhook", hint: "hooks.slack.com", pattern: regexp.MustCompile(`hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9/]{20,})`)},
	{kind: "stripe-key", hint: "k_", pattern: regexp.MustCompile(`\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b`)},
	{kind: "webhook-secret", hint: "whsec_", pattern: regexp.MustCompile(`\b(whsec_[A-Za-z0-9+/=]{24,})`)},
	{kind: "google-api-key", hint: "aiza", pattern: regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})`)},
	{kind: "google-oauth", hint: "gocspx-", pattern: regexp.MustCompile(`\b(GOCSPX-[A-Za-z0-9_-]{20,})`)},
	{kind: "google-oauth", hint: "ya29.", pattern: regexp.MustCompile(`\b(ya29\.[A-Za-z0-9_-]{20,})`)},
	{kind: "api-key", hint: "sk-", pattern: regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{20,})`), check: looksRandom},
	{kind: "api-key", hint: "xai-", pattern: regexp.MustCompile(`\b(xai-[A-Za-z0-9]{40,})\b`)},
	{kind: "api-key", hint: "gsk_", pattern: regexp.MustCompile(`\b(gsk_[A-Za-z0-9]{40,})\b`)},
	{kind: "api-key", hint: "hf_", pattern: regexp.MustCompile(`\b(hf_[A-Za-z0-9]{30,})\b`)},
	{kind: "npm-token", hint: "npm_", pattern: regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`)},
	{kind: "pypi-token", hint: "pypi-", pattern: regexp.MustCompile(`\b(pypi-[A-Za-z0-9_-]{50,})`)},
	{kind: "docker-token", hint: "dckr_pat_", pattern: regexp.MustCompile(`\b(dckr_pat_[A-Za-z0-9_-]{20,})`)},
	{kind: "sendgrid-key", hint: "sg.", pattern: regexp.MustCompile(`\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})`)},
	{kind: "digitalocean-token", hint: "_v1_", pattern: regexp.MustCompile(`\b(do[opr]_v1_[a-f0-9]{64})\b`)},
	{kind: "shopify-token", hint: "shp", pattern: regexp.MustCompile(`\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b`)},
	{kind: "vault-token", hint: "hv", pattern: regexp.MustCompile(`\b(hv[bs]\.[A-Za-z0-9_-]{20,})`)},
	{kind: "atlassian-token", hint: "atatt3", pattern: regexp.MustCompile(`\b(ATATT3[A-Za-z0-9_=-]{50,})`)},
	{kind: "databricks-token", hint: "dapi", pattern: regexp.MustCompile(`\b(dapi[a-f0-9]{32})\b`)},
	{kind: "telegram-token", hint: ":aa", pattern: regexp.MustCompile(`\b(\d{8,10}:AA[A-Za-z0-9_-]{33})`)},
	{kind: "age-key", hint: "age-secret-key-", pattern: regexp.MustCompile(`\b(AGE-SECRET-KEY-1[0-9A-Z]{40,})\b`)},
	{kind: "azure-key", hint: "key=", pattern: regexp.MustCompile(`(?i)\b(?:account|sharedaccess)key=([A-Za-z0-9+/]{40,}={0,2})`)},
	{kind: "jwt", hint: "eyj", pattern: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})`)},
	{kind: "authorization", hint: "bearer", pattern: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})`), check: looksRandom},
	{kind: "authorization", hint: "basic", pattern: regexp.MustCompile(`(?i)\bauthorization\b[^A-Za-z0-9]{1,8}basic\s+([A-Za-z0-9+/=]{8,})`)},
	{kind: "url-password", hint: "://", pattern: regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@'"` + "`" + `\\]*:([^\s/@'"` + "`" + `\\]{3,})@`), check: urlPassword},
}

// secretName matches names whose value is a credential. The name has to end
// there, give or take a plural or a number: "password" and "STRIPE_API_KEY_2"
// hold one, "passwordField" and "token_count" do not.
const secretName = `[A-Za-z0-9_.-]*?(?:passw(?:or)?d|passphrase|pwd|secret|token|credentials?|` +
	`(?:api|access|auth|client|encryption|master|private|secret|service|signing|shared|storage|webhook)[_-]?key|` +
	`secret[_-]?key[_-]?base|connection[_-]?string)s?[_-]?\d{0,2}`

// credentialWords holds a part of every name secretName can match.
var credentialWords = []string{"passw", "passphrase", "pwd", "secret", "token", "credential", "key", "string"}

var (
	// quotedAssignment covers source code, JSON and YAML: name = "value",
	// "name": "value", const name: string = 'value', name("value"). Backslashes
	// before a quote appear when the text is itself inside a JSON string.
	quotedAssignment = regexp.MustCompile(`(?i)\b(` + secretName + `)\\*["'` + "`" + `]?\]?(?:\s*:\s*[a-z][\w<>\[\]|. ]{0,40})?\s*(?::=|=>|==?|:|\()\s*(?:[a-z]{1,2})?\\*["'` + "`" + `]([^\s"'` + "`" + `\\]{6,512})\\*["'` + "`" + `]`)

	// envAssignment covers unquoted KEY=value and key: value lines in env,
	// properties, YAML and Dockerfile text. The leading part allows the prefixes
	// that diffs and the file tools put in front of a line.
	envAssignment = regexp.MustCompile(`(?i)^(?:\d+\|)?[+\- ]?[ \t]*(?:-[ \t]+)?(?:(?:export|env|arg|set)[ \t]+)?(` + secretName + `)([ \t]*[=:][ \t]*)([^\s"'` + "`" + `\\(){},;]{8,512})\s*$`)

	pemBegin  = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	pemEnd    = regexp.MustCompile(`-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	pemChunk  = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)
	pemInLine = regexp.MustCompile(`(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)(.+?)(-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)`)

	// keyBodyLine is one full line of a PEM body seen without its BEGIN line, as
	// when a tool reads the middle of a file.
	keyBodyLine = regexp.MustCompile(`(?m)^(?:\d+\|)?[+\- ]?[ \t"']*([A-Za-z0-9+/]{64}|[A-Za-z0-9+/]{70}|[A-Za-z0-9+/]{76})(?:\\n)?["']?[ \t+,;]*\r?$`)

	// wordList is a name made of words, such as "s3_express_session_auth".
	wordList = regexp.MustCompile(`^[A-Za-z]+\d{0,2}(?:[_\-.:/][A-Za-z]+\d{0,2})+$`)

	dottedName = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)+$`)
)

var placeholderWords = []string{
	"example", "changeme", "change-me", "change_me", "placeholder", "redacted", "masked_secret",
	"your-", "your_", "yourpass", "xxxx", "****", "....", "<", "${", "{{", "$(", "#{", "%(", "%s", "%v", "{}",
}

func notPlaceholder(value string) bool {
	lower := strings.ToLower(value)
	for _, word := range placeholderWords {
		if strings.Contains(lower, word) {
			return false
		}
	}
	return !strings.HasPrefix(value, "$") && !strings.HasPrefix(value, "%") && strings.Trim(value, value[:1]) != ""
}

type shape struct {
	lower, upper, digit, symbol, nonASCII bool
	entropy                               float64
}

func shapeOf(value string) shape {
	var s shape
	counts := make(map[rune]int, len(value))
	total := 0
	for _, r := range value {
		counts[r]++
		total++
		switch {
		case r > unicode.MaxASCII:
			s.nonASCII = true
		case r >= 'a' && r <= 'z':
			s.lower = true
		case r >= 'A' && r <= 'Z':
			s.upper = true
		case r >= '0' && r <= '9':
			s.digit = true
		case !strings.ContainsRune("_-./:", r):
			s.symbol = true
		}
	}
	for _, n := range counts {
		p := float64(n) / float64(total)
		s.entropy -= p * math.Log2(p)
	}
	return s
}

// looksRandom tells generated values from words and identifiers.
func looksRandom(value string) bool {
	if !notPlaceholder(value) {
		return false
	}
	s := shapeOf(value)
	return s.digit && (s.lower || s.upper) && s.entropy >= 3.5
}

// secretValue judges a literal assigned to a name that says it is a credential.
// Names ending in password hold human-made values, so words count there too.
func secretValue(name, value string) bool {
	if !notPlaceholder(value) || dottedName.MatchString(value) || strings.Contains(value, "://") {
		return false
	}
	s := shapeOf(value)
	if s.nonASCII {
		return false
	}
	if lower := strings.ToLower(name); strings.Contains(lower, "pass") || strings.HasSuffix(lower, "pwd") {
		if (s.digit || s.symbol) && (s.lower || s.upper) {
			return true
		}
		return len(value) >= 8 && !strings.Contains(strings.ToLower(value), "pass") && !strings.ContainsAny(value, "-_./:")
	}
	if len(value) < 8 || wordList.MatchString(value) {
		return false
	}
	if s.digit {
		return (s.lower || s.upper) && s.entropy >= 2.5
	}
	return s.lower && s.upper && len(value) >= 20 && s.entropy >= 4 && !strings.ContainsAny(value, "_-./:")
}

// urlPassword skips the words documentation writes in user:password@host.
func urlPassword(value string) bool {
	switch strings.ToLower(strings.Trim(value, "[]")) {
	case "pass", "password", "passwd", "pwd", "pw", "token", "secret", "x-oauth-basic":
		return false
	}
	return notPlaceholder(value)
}

// envValue is stricter than secretValue unless the line is clearly an env-file
// line, because unquoted text in source code is usually an expression.
func envValue(name, separator, value string) bool {
	if !secretValue(name, value) {
		return false
	}
	if name == strings.ToUpper(name) && separator == "=" {
		return true
	}
	return len(value) >= 16 && looksRandom(value) && !strings.ContainsAny(value, "[]")
}
