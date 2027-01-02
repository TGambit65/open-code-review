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
}

// credentialWords holds a part of every name parseName accepts.
var credentialWords = []string{"pass", "pwd", "secret", "token", "credential", "key", "auth"}

// keyOwners make a "key" a credential; "sort key" and "primary key" are none.
var keyOwners = []string{
	"access", "account", "api", "auth", "client", "deploy", "encryption", "hmac", "jwt", "license", "master",
	"private", "secret", "service", "session", "shared", "signing", "ssh", "webhook",
}

// passOwners do the same for the short form "pass", which is also a verb.
var passOwners = []string{
	"admin", "app", "auth", "basic", "db", "database", "ftp", "http", "imap", "ldap", "login", "mail", "mysql", "pg",
	"postgres", "proxy", "redis", "root", "service", "smtp", "ssh", "sudo", "user",
}

// editions are endings that leave a name what it was.
var editions = []string{
	"backup", "base", "current", "default", "demo", "dev", "development", "live", "local", "new", "old", "plain",
	"plaintext", "preprod", "prev", "previous", "primary", "prod", "production", "qa", "sandbox", "secondary",
	"stage", "staging", "test", "testing", "uat", "v", "value",
}

var readingVerbs = []string{
	"assert", "check", "compare", "confirm", "count", "delete", "expect", "fetch", "find", "forgot", "format", "get", "has",
	"hide", "is", "load", "lookup", "match", "parse", "read", "remove", "render", "require", "reset", "show", "test",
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
	case endsWith("token"):
		n.kind = "token"
	case endsWith("secret", "credential"):
		n.kind = "secret"
	case endsWith("apikey", "accesskey", "authkey", "secretkey", "privatekey"), last == "key" && slices.Contains(keyOwners, owner):
		n.kind = "key"
	case last == "key" && len(words) > 1, last == "auth" && len(words) == 1:
		n.kind, n.weak = "key", true
	default:
		return n, false
	}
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
	// setting is a value in a settings file or an environment variable, where a
	// password name is nearly always followed by the password.
	setting
)

// holds reports whether value, found under n, is a credential to hide.
func (n name) holds(value string, in values) bool {
	if !stands(value) {
		return false
	}
	s := shapeOf(value)
	if s.nonASCII || isProse(value) {
		return false
	}
	if n.weak {
		return len(value) >= 20 && looksRandom(value)
	}
	if n.kind == "password" {
		switch {
		case in == setting:
			return len(value) >= 4 && s.letter() || len(value) >= 6
		case len(value) < 6, dottedName.MatchString(value):
			return false
		case (s.digit || s.symbol) && s.letter():
			return true
		}
		return len(value) >= 8 && s.letter() && !strings.Contains(strings.ToLower(value), "pass") && !strings.ContainsAny(value, "-_./: ")
	}
	if len(value) < 8 || nameLike(value) || dottedName.MatchString(value) || number.MatchString(value) {
		return false
	}
	if s.digit {
		return s.letter() && s.entropy >= 2.5
	}
	return s.lower && s.upper && len(value) >= 20 && s.entropy >= 4 && !strings.ContainsAny(value, "_-./: ")
}

// isProse spots labels and messages, such as "Enter your password".
func isProse(value string) bool {
	words := 0
	for field := range strings.FieldsSeq(value) {
		if plainWord.MatchString(strings.Trim(field, ".,!?:'")) {
			words++
		}
	}
	return words >= 3
}

// filetype is what is known about the file a piece of text comes from.
type filetype int

const (
	source filetype = iota
	// lineSettings files give a value the rest of its line.
	lineSettings
	// yaml files do so after a colon, and hold shell commands as well.
	yaml
	// shell files end an unquoted value at the next blank or operator.
	shell
	markup
)

var (
	filetypes = map[string]filetype{
		".yml": yaml, ".yaml": yaml, ".properties": lineSettings, ".ini": lineSettings, ".cfg": lineSettings,
		".cnf": lineSettings, ".conf": lineSettings, ".toml": lineSettings, ".env": lineSettings, ".npmrc": lineSettings,
		".pypirc": lineSettings, ".netrc": lineSettings, ".service": lineSettings, ".tfvars": lineSettings,
		".sh": shell, ".bash": shell, ".zsh": shell, ".fish": shell, ".ps1": shell, ".bat": shell, ".cmd": shell,
		".dockerfile": shell, ".mk": shell,
		".xml": markup, ".config": markup, ".csproj": markup, ".plist": markup, ".props": markup, ".xaml": markup,
	}
	wholeNames = regexp.MustCompile(`(?i)^(?:dockerfile|containerfile|makefile)(?:\.|$)`)
	dotEnv     = regexp.MustCompile(`(?i)^\.env(?:\.|$)|\.env$`)
)

func filetypeOf(file string) filetype {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(file), `\`, "/"))
	if dotEnv.MatchString(base) {
		return lineSettings
	}
	if wholeNames.MatchString(base) {
		return shell
	}
	return filetypes[strings.ToLower(path.Ext(base))]
}

func isBlank(c byte) bool { return unicode.IsSpace(rune(c)) }
