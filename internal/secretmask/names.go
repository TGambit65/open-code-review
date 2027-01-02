// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 alibaba/open-code-review Contributors

package secretmask

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// name is an identifier whose value is, or can be, a credential.
type name struct {
	kind string
	// weak names, such as "STORAGE_KEY", mostly hold something else, so only a
	// long random value counts.
	weak bool
	// allCaps names are environment variables or constants.
	allCaps bool
	// verb names, such as "validatePassword", are given something else to work on.
	verb bool
	// task names, such as "reset-password", say what to do. "test_password" can
	// also be the password for a test.
	task bool
	// settingsOnly names, such as "jdbc.pass", mean something else in code.
	settingsOnly bool
	// random names, such as a plain "token", stand next to words as well, so
	// only a value with digits in it counts.
	random bool
}

// credentialWords holds a part of every name parseName accepts.
var credentialWords = []string{"pass", "pwd", "secret", "token", "credential", "key", "auth"}

// keyOwners make a "key" a credential; "sort key" and "primary key" are none.
var keyOwners = []string{
	"access", "account", "api", "auth", "client", "deploy", "encryption", "hmac", "jwt", "license", "master",
	"private", "secret", "service", "session", "shared", "signing", "ssh", "webhook",
}

// tokenOwners do the same for a "token" made of words: "max tokens" and "pad
// token" have none.
var tokenOwners = append([]string{
	"admin", "bearer", "bot", "github", "gitlab", "id", "npm", "push", "refresh", "registry", "slack", "user",
}, keyOwners...)

// referrers start the name of a setting that says which secret to use.
var referrers = []string{"existing", "image", "pull"}

// passOwners do the same for the short form "pass", which is also a verb.
var passOwners = []string{
	"admin", "app", "auth", "basic", "db", "database", "ftp", "http", "imap", "ldap", "login", "mail", "mysql", "pg",
	"postgres", "proxy", "redis", "root", "service", "smtp", "ssh", "sudo", "user",
	"datasource", "jdbc", "jms", "keystore", "mongo", "rabbitmq", "sftp", "truststore",
}

// editions are endings that leave a name what it was.
var editions = []string{
	"backup", "base", "current", "default", "demo", "dev", "development", "live", "local", "new", "old", "plain",
	"plaintext", "preprod", "prev", "previous", "primary", "prod", "production", "qa", "sandbox", "secondary",
	"stage", "staging", "test", "testing", "uat", "v", "value",
}

var readingVerbs = []string{
	"assert", "check", "compare", "confirm", "count", "decode", "decrypt", "delete", "encode", "encrypt", "enumerate", "expect",
	"fetch", "find", "forgot", "format", "get", "has", "hash", "hide", "is", "list", "load", "lookup", "match", "parse", "read", "remove", "render", "require", "reset", "show", "test",
	"use", "validate", "verify",
}

// parseName reports whether an identifier names a credential. The name has to
// end there, give or take an edition or a number: "password" and
// "STRIPE_API_KEY_PROD" hold one, "passwordField" and "token_count" do not.
func parseName(text string) (name, bool) {
	words := splitWords(text)
	first := ""
	if len(words) > 0 {
		first = words[0]
	}
	n := name{allCaps: text == strings.ToUpper(text), verb: slices.Contains(readingVerbs, first)}
	n.task = n.verb && first != "test" && first != "confirm"
	separated := n.allCaps || strings.ContainsAny(text, "_-.")
	for len(words) > 1 {
		last := words[len(words)-1]
		if strings.Trim(last, "0123456789") != "" && !(separated && slices.Contains(editions, last)) {
			break
		}
		words = words[:len(words)-1]
	}
	if len(words) == 0 {
		return n, false
	}
	last := words[len(words)-1]
	if last != "pass" {
		last = strings.TrimSuffix(last, "s")
	}
	owner := ""
	if len(words) > 1 {
		owner = words[len(words)-2]
	}
	endsWith := func(endings ...string) bool {
		return slices.ContainsFunc(endings, func(ending string) bool { return strings.HasSuffix(last, ending) })
	}
	switch {
	case endsWith("password", "passwd", "passphrase", "pwd", "userpas", "dbpas"),
		last == "pass" && (len(words) == 1 || n.allCaps || slices.Contains(passOwners, owner)):
		n.kind = "password"
	case last == "pass" && strings.Contains(text, "."):
		n.kind, n.settingsOnly = "password", true
	case endsWith("token"):
		n.kind, n.random = "token", last == "token" && !slices.Contains(tokenOwners, owner)
	case endsWith("secret", "credential"):
		n.kind = "secret"
	case endsWith("apikey", "accesskey", "authkey", "secretkey", "privatekey"), last == "key" && slices.Contains(keyOwners, owner):
		n.kind = "key"
	case last == "key" && len(words) > 1, last == "auth" && len(words) == 1:
		n.kind, n.weak = "key", true
	default:
		return n, false
	}
	// Kubernetes writes "secretKey" for the name of an entry in a secret.
	n.random = n.random || slices.Contains(referrers, first) || text == "secretKey"
	return n, true
}

// splitWords takes an identifier apart at separators and capitals.
func splitWords(text string) []string {
	var words []string
	start := 0
	flush := func(end int) {
		if end > start {
			words = append(words, strings.ToLower(text[start:end]))
		}
		start = end
	}
	runes := []byte(text)
	for i, c := range runes {
		switch {
		case strings.IndexByte("_-.$", c) >= 0:
			flush(i)
			start = i + 1
		case i == start:
		case isUpper(c) && (!isUpper(runes[i-1]) || i+1 < len(runes) && isLower(runes[i+1])):
			flush(i)
		case isDigit(c) != isDigit(runes[i-1]):
			flush(i)
		}
	}
	flush(len(text))
	return words
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWordByte(c byte) bool {
	return isUpper(c) || isLower(c) || isDigit(c) || c == '_' || c == '$'
}

// values says how a credential is judged once its name is known.
type values int

const (
	// literal is a quoted string in source code, next to many that are no
	// credential: labels, routes, names of other things.
	literal values = iota
	// variableValue belongs to an environment variable or a constant in code.
	variableValue
	// setting is a value in a settings file or an environment variable, where a
	// password name is nearly always followed by the password.
	setting
)

// holds reports whether value, found under n, is a credential to hide.
func (n name) holds(value string, in values) bool {
	if !stands(value) || n.settingsOnly && in != setting {
		return false
	}
	s := shapeOf(value)
	if s.nonASCII || isProse(value, in) {
		return false
	}
	if n.weak {
		return len(value) >= 20 && looksRandom(value)
	}
	if n.kind == "password" {
		switch {
		case in != literal:
			return len(value) >= 4 && s.letter() || len(value) >= 6
		case len(value) < 6, dottedName.MatchString(value):
			return false
		case (s.digit || s.symbol) && s.letter():
			return true
		}
		return len(value) >= 8 && s.letter() && !strings.Contains(strings.ToLower(value), "pass") && !strings.ContainsAny(value, "-_./: ")
	}
	if len(value) < 8 || dottedName.MatchString(value) || number.MatchString(value) {
		return false
	}
	if in == setting && !n.random && inWords(value, s) || selfNamed.MatchString(value) {
		return true
	}
	if nameLike(value) {
		return false
	}
	if s.digit {
		return s.letter() && s.entropy >= 2.5
	}
	return s.lower && s.upper && len(value) >= 20 && s.entropy >= 4 && !strings.ContainsAny(value, "_-./: ")
}

// inWords reports whether a value made of words can be the secret itself. A
// path, a file and the name of a variable only say where the secret is.
func inWords(value string, s shape) bool {
	return s.letter() && !strings.ContainsAny(value, "/:") && !fileName.MatchString(value) && !constant.MatchString(value)
}

// isProse spots labels and messages, such as "Enter your password". In a
// settings file, a few words in lower case can be a passphrase.
func isProse(value string, in values) bool {
	words, message := 0, isUpper(value[0])
	for field := range strings.FieldsSeq(value) {
		word := strings.Trim(field, ".,!?:'")
		if plainWord.MatchString(word) {
			words++
			word = strings.ToLower(word)
			message = message || strings.Contains(word, "pass") || messageWords[word]
		}
	}
	return words >= 3 && (in != setting || message)
}

// filetype is what is known about the file a piece of text comes from.
type filetype int

const (
	// unknown text has no file, or one of a kind that isn't listed here.
	unknown filetype = iota
	// code is a programming language.
	code
	// quotingCode is code in which backticks hold text. Elsewhere they can run
	// a command.
	quotingCode
	// document files show passwords and commands between backticks.
	document
	// lineSettings files give a value the rest of its line.
	lineSettings
	// env files do so too, but a shell can read them as commands.
	env
	// yaml files do so after a colon, and hold shell commands as well.
	yaml
	// terraform files hold expressions next to their settings.
	terraform
	// shell files end an unquoted value at the next blank or operator.
	shell
	docker
	markup
)

func (f filetype) isCode() bool     { return f == code || f == quotingCode }
func (f filetype) isSettings() bool { return f >= lineSettings }

// quotesWithBackticks reports whether backticks after operator hold text.
func (f filetype) quotesWithBackticks(operator string) bool {
	return f == quotingCode || f == document && operator != "="
}

// extensions lists what belongs to each kind of file.
var extensions = map[filetype]string{
	code: ".py .pyi .rb .php .java .kt .kts .groovy .gradle .scala .rs .c .h .cc .cpp .cxx .hpp .hh .m .mm .cs .fs .vb " +
		".swift .dart .lua .pl .pm .r .jl .ex .exs .erl .clj .sql",
	quotingCode:  ".js .jsx .mjs .cjs .ts .tsx .mts .cts .vue .svelte .astro .go",
	document:     ".md .mdx .markdown .rst .adoc",
	lineSettings: ".properties .ini .cnf .toml .npmrc .pypirc .netrc .service .tfvars",
	env:          ".env .conf .cfg",
	yaml:         ".yml .yaml",
	terraform:    ".tf .hcl",
	shell:        ".sh .bash .zsh .fish .ksh .ps1 .psm1 .bat .cmd .mk",
	docker:       ".dockerfile",
	markup:       ".xml .config .csproj .plist .props .xaml",
}

var (
	filetypes = func() map[string]filetype {
		known := map[string]filetype{}
		for kind, list := range extensions {
			for extension := range strings.FieldsSeq(list) {
				known[extension] = kind
			}
		}
		return known
	}()
	makefile   = regexp.MustCompile(`(?i)^(?:gnu)?makefile(?:\.|$)`)
	dockerfile = regexp.MustCompile(`(?i)^(?:dockerfile|containerfile)(?:\.|$)`)
	dotEnv     = regexp.MustCompile(`(?i)^\.env(?:\.|$)|\.env$`)
)

func filetypeOf(file string) filetype {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(file), `\`, "/"))
	switch {
	case dotEnv.MatchString(base):
		return env
	case dockerfile.MatchString(base):
		return docker
	case makefile.MatchString(base):
		return shell
	}
	return filetypes[strings.ToLower(path.Ext(base))]
}

func isBlank(c byte) bool { return unicode.IsSpace(rune(c)) }
