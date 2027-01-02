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
	// named values have no shape of their own: only the text around them says
	// that they are credentials.
	named bool
}

const urlUser = `[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@'"` + "`" + `\\]*`

var tokenRules = []tokenRule{
	{kind: "aws-access-key", hint: "a", pattern: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b`)},
	{kind: "github-token", hint: "gh", pattern: regexp.MustCompile(`\b(gh[opsur]_[A-Za-z0-9]{36,255})\b`), check: looksGenerated},
	{kind: "github-token", hint: "github_pat_", pattern: regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{22,255})\b`), check: looksGenerated},
	{kind: "gitlab-token", hint: "glpat-", pattern: regexp.MustCompile(`\b(glpat-[A-Za-z0-9_.-]{20,})`)},
	{kind: "slack-token", hint: "xox", pattern: regexp.MustCompile(`\b(xox[abceoprs]-[A-Za-z0-9-]{10,})`)},
	{kind: "slack-token", hint: "xapp-", pattern: regexp.MustCompile(`\b(xapp-\d-[A-Za-z0-9-]{10,})`)},
	{kind: "slack-webhook", hint: "hooks.slack.com", pattern: regexp.MustCompile(`hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9/]{20,})`), named: true},
	{kind: "stripe-key", hint: "k_", pattern: regexp.MustCompile(`\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b`)},
	{kind: "webhook-secret", hint: "whsec_", pattern: regexp.MustCompile(`\b(whsec_[A-Za-z0-9+/=]{24,})`)},
	{kind: "google-api-key", hint: "aiza", pattern: regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})`)},
	{kind: "google-oauth", hint: "gocspx-", pattern: regexp.MustCompile(`\b(GOCSPX-[A-Za-z0-9_-]{20,})`)},
	{kind: "google-oauth", hint: "ya29.", pattern: regexp.MustCompile(`\b(ya29\.[A-Za-z0-9_-]{20,})`)},
	{kind: "api-key", hint: "sk-", pattern: regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{20,})`), check: looksRandom},
	{kind: "api-key", hint: "xai-", pattern: regexp.MustCompile(`\b(xai-[A-Za-z0-9]{40,})\b`), check: looksGenerated},
	{kind: "api-key", hint: "gsk_", pattern: regexp.MustCompile(`\b(gsk_[A-Za-z0-9]{40,})\b`), check: looksGenerated},
	{kind: "api-key", hint: "hf_", pattern: regexp.MustCompile(`\b(hf_[A-Za-z0-9]{30,})\b`), check: looksGenerated},
	{kind: "npm-token", hint: "npm_", pattern: regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`), check: looksGenerated},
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
	{kind: "azure-key", hint: "key=", pattern: regexp.MustCompile(`(?i)\b(?:account|sharedaccess)key=([A-Za-z0-9+/]{40,}={0,2})`), named: true},
	{kind: "jwt", hint: "eyj", pattern: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})`)},
	{kind: "authorization", hint: "bearer", pattern: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})`), check: looksRandom, named: true},
	{kind: "authorization", hint: "basic", pattern: regexp.MustCompile(`(?i)\bauthorization\b[^A-Za-z0-9]{1,8}basic\s+([A-Za-z0-9+/=]{8,})`), named: true},
	// A password can hold an @, and careless ones a slash.
	{kind: "url-password", hint: "://", pattern: regexp.MustCompile(urlUser + `:([^\s'"` + "`" + `\\<>/?#]{3,})@[A-Za-z0-9\[$]`), check: urlPassword, named: true},
	{kind: "url-password", hint: "://", pattern: regexp.MustCompile(urlUser + `:([^\s'"` + "`" + `\\<>@]{3,})@[A-Za-z0-9\[$]`), check: urlPassword, named: true},
	{kind: "password", hint: "curl", pattern: regexp.MustCompile(`\bcurl\b[^\n]*?\s(?:-u|--user)[ =]*["']?[^\s:"']+:([^\s"'\\]{3,})`), check: urlPassword, named: true},
	{kind: "password", hint: "mysql", pattern: regexp.MustCompile(`\bmysql(?:dump|admin|import)?\b[^\n|;&]*?\s-p([^\s"'\\|;&]{4,})`), check: urlPassword, named: true},
	{kind: "password", hint: "identified", pattern: regexp.MustCompile(`(?i)\b(?:user|grant)\b[^\n]*?\bidentified\s+(?:with\s+\S+\s+)?by\s+\\*["']([^\s"'\\]{4,})`), check: urlPassword, named: true},
}

var (
	pemBegin  = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	pemEnd    = regexp.MustCompile(`-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
	pemChunk  = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)
	pemInLine = regexp.MustCompile(`(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)((?:[A-Za-z0-9+/= ]|\\+[nr])+)(-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)`)

	// pemLine is a line that can stand between BEGIN and END: base64, a header
	// of an encrypted key, or nothing. Group 1 is its margin, 2 the base64.
	pemLine = regexp.MustCompile(`^(?:\d+\|)?[+\- ]?([ \t"'#*/]*)(?:([A-Za-z0-9+/]{2,76}={0,2})|(?:Proc-Type|DEK-Info|Version|Comment): [^(){};]*)?(?:\\n)?["']?[ \t+,;\\]*\r?\n?$`)

	// keyBodyLine is one full line of a PEM body seen without its BEGIN line, as
	// when a tool reads the middle of a file.
	keyBodyLine = regexp.MustCompile(`(?m)^(?:\d+\|)?[+\- ]?[ \t"']*([A-Za-z0-9+/]{64}|[A-Za-z0-9+/]{70}|[A-Za-z0-9+/]{76})(?:\\n)?["']?[ \t+,;]*\r?$`)

	dottedName = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)+$`)
	identifier = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	variable   = regexp.MustCompile(`^(?:\$(?:[A-Z_][A-Z0-9_]*|[A-Za-z_]+|\d+)|[:@][A-Za-z_]+)$`)
	bracketed  = regexp.MustCompile(`<[A-Za-z][\w -]*>|\{[A-Za-z_][\w.!:]*\}`)
	// validation is a rule for a value, such as "string|min:8" or
	// "bytes,1,opt,name=key", and no value.
	validation = regexp.MustCompile(`^(?:\w+(?::[\w,]+)?(?:\|\w+(?::[\w,]+)?)+|\w+(?:,[\w.=]+)+)$`)
	// expression is part of a regular expression.
	expression = regexp.MustCompile(`^\^|\\[dwsS]|\[(?:\^|a-z|A-Z|0-9)|\{\d+,\d*\}`)
	call       = regexp.MustCompile(`[A-Za-z_][\w.]*\([^()]*\)`)
	// command is a few words of which one is a program, an option or a path.
	command = regexp.MustCompile(`^(?:sudo|env|eval|exec|source|sh|bash|zsh|cmd|powershell|pwsh|npx|npm|yarn|pnpm|bunx?|node|deno|` +
		`python3?|pip3?|uvx?|ruby|perl|php|java|go|make|docker|kubectl|curl|wget|nc|ssh|scp|git|rm|cp|mv|chmod)\s|` +
		`\s(?:--?[A-Za-z]|\.{0,2}/[\w.]|[\w-]+\.[A-Za-z])`)
	publicKey = regexp.MustCompile(`^(?:ssh|ecdsa|sk)-[a-z0-9@.-]+ `)
	number    = regexp.MustCompile(`^[-+]?[\d.]+(?:[eE][-+]?\d+)?$`)
	plainWord = regexp.MustCompile(`^[A-Za-z]{1,20}$`)
	// query is what an address can hold after its path.
	query = regexp.MustCompile(`\?[\w-]+=.*$`)
	// constant is the name of an environment variable.
	constant = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	fileName = regexp.MustCompile(`(?i)\.(?:pem|key|crt|cer|der|pub|p12|pfx|jks|gpg|asc|json|ya?ml|toml|txt|env|conf|ini)$`)
	// selfNamed is a word that calls itself secret, such as "mysupersecretkey".
	selfNamed = regexp.MustCompile(`^(?:[a-z]{3,}secret[a-z]*|[a-z]*secret[a-z]{3,})$`)
	// namePart is one part of a made-up name, such as "app", "state2" or "2024".
	namePart = regexp.MustCompile(`^(?:[A-Za-z]{1,24}\d{0,3}|\d{1,4})$`)
)

var placeholderWords = []string{
	"example", "changeme", "change-me", "change_me", "placeholder", "redacted", "masked_secret",
	"your-", "your_", "yourpass", "xxxx", "****", "....", "${", "{{", "$(", "#{", "%(", "%s", "%v", "{}", "`",
	"<%", "<?", "@{", "@(", "{$", `\(`,
}

// notValues are words that say something about a credential instead of being one.
var notValues = map[string]bool{
	"true": true, "false": true, "null": true, "none": true, "nil": true, "undefined": true, "required": true,
	"optional": true, "string": true, "text": true, "hidden": true, "secret": true, "token": true, "prompt": true,
	"password": true, "passwd": true, "passphrase": true, "unset": true, "empty": true, "default": true,
	"enabled": true, "disabled": true, "inherit": true, "automatic": true, "generated": true, "external": true,
	"internal": true, "keychain": true, "environment": true, "unknown": true, "anonymous": true,
}

// messageWords are common in a label or a message, and rare in a passphrase.
var messageWords = map[string]bool{
	"a": true, "an": true, "and": true, "at": true, "be": true, "can": true, "cannot": true, "confirm": true, "credentials": true,
	"current": true, "enter": true, "for": true, "forgot": true, "from": true, "if": true, "in": true, "incorrect": true,
	"invalid": true, "is": true, "must": true, "new": true, "not": true, "of": true, "or": true,
	"please": true, "required": true, "reset": true, "the": true, "this": true, "to": true, "use": true,
	"with": true, "your": true,
}

// stands reports whether value could be a credential at all, whatever its name.
func stands(value string) bool {
	lower := strings.ToLower(value)
	for _, word := range placeholderWords {
		if strings.Contains(lower, word) {
			return false
		}
	}
	return value != "" && !notValues[lower] && strings.Trim(value, value[:1]) != "" &&
		!variable.MatchString(value) && !strings.HasPrefix(value, "%") && !bracketed.MatchString(value) &&
		!strings.Contains(value, "://") && !strings.HasPrefix(lower, "arn:") && !publicKey.MatchString(value) &&
		!validation.MatchString(value) && !expression.MatchString(value) && !isPath(value) && !isCode(value)
}

// isCode spots a value that runs over the end of its string or comment, as in
// /* password: " */ run(x) /* " */, or that something else can run. What it holds
// is for the reviewer to see.
func isCode(value string) bool {
	if strings.Contains(value, "*/") || strings.Contains(value, "/*") || call.MatchString(value) || command.MatchString(value) {
		return true
	}
	return strings.ContainsAny(value, " \t\"'") && strings.ContainsAny(value, "(){}[];=|&")
}

// nameLike tells names made of words and short numbers, such as
// "app_state_2024", "alt+shift+1" or "@app/settings:v1", from generated values.
func nameLike(value string) bool {
	if identifier.MatchString(value) && camelName(value) {
		return true
	}
	parts := strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune("_-./:@+|~, ", r) })
	words := 0
	for _, part := range parts {
		if !namePart.MatchString(part) && !camelName(part) {
			return false
		}
		if unicode.IsLetter(rune(part[0])) {
			words++
		}
	}
	return words > 0 && (len(parts) > 1 || len(parts[0]) < len(value))
}

// camelName spots names such as "EncapsulationKey1024".
func camelName(value string) bool {
	words, letters := 0, 0
	for _, word := range splitWords(value) {
		switch {
		case !isDigit(word[0]):
			words++
			letters += len(word)
		case len(word) > 4:
			return false
		}
	}
	return words > 1 && letters >= 4*words && strings.ToLower(value) != value
}

func isPath(value string) bool {
	trimmed := strings.TrimLeft(query.ReplaceAllString(value, ""), ".~")
	if !strings.HasPrefix(trimmed, "/") {
		return false
	}
	return nameLike(strings.NewReplacer("{", "", "}", "", "*", "", ":", "").Replace(trimmed))
}

type shape struct {
	lower, upper, digit, symbol, nonASCII bool
	entropy                               float64
}

func (s shape) letter() bool { return s.lower || s.upper }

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
		case !strings.ContainsRune("_-./: ", r):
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
	if !stands(value) || nameLike(value) {
		return false
	}
	s := shapeOf(value)
	return s.digit && s.letter() && s.entropy >= 3.5
}

// looksGenerated is for shapes that a long name could have too.
func looksGenerated(value string) bool {
	s := shapeOf(value)
	return s.digit && s.letter() && s.entropy >= 3.5
}

// urlPassword skips the words documentation writes in user:password@host, and
// the port and path of an address that has an @ further on.
func urlPassword(value string) bool {
	word := strings.ToLower(strings.Trim(value, "[]"))
	switch word {
	case "pass", "pwd", "pw", "x-oauth-basic":
		return false
	}
	if port, _, hasPath := strings.Cut(value, "/"); hasPath && strings.Trim(port, "0123456789") == "" {
		return false
	}
	return stands(word) && stands(value)
}
