// Package secret finds likely credentials in short pieces of text, such as the lines of a public
// code-search result. It looks for a small set of patterns: an assignment to a name that ends in a
// password, secret or token word, an AWS access key ID, and a private-key header. It favours
// precision over recall: a value that looks like a placeholder, template or code reference is not
// a secret.
package secret

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kinds of secret.
const (
	Password     = "password"
	Secret       = "secret"
	Token        = "token"
	AWSAccessKey = "aws-access-key"
	PrivateKey   = "private-key"
)

// minValue is the fewest runes an assigned value needs to count as a secret.
const minValue = 4

// Result is what Scan found in a text.
type Result struct {
	// Kinds are the kinds of secret found, sorted and each once.
	Kinds []string
	// Lines are the lines of the text that held a secret, in order.
	Lines []string
}

var (
	// assignment is a name, an optional closing quote, and an assignment or key separator.
	assignment = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]*)["']?[ \t]*(:=|=>|=|:)[ \t]*`)
	// awsKeyID is an AWS access key ID: a long-term (AKIA) or temporary (ASIA) one.
	awsKeyID = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)
	// privateKey is a PEM, OpenSSH or PGP private-key header.
	privateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// codeRef is a dotted reference such as process.env.DB_PASS or self.password.
	codeRef = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$`)
)

// Scan finds the secrets in text, whose lines are separated by "\n".
func Scan(text string) Result {
	found := map[string]bool{}
	var held []string
	for line := range strings.SplitSeq(text, "\n") {
		kinds := map[string]bool{}
		assignmentKinds(line, kinds)
		if awsKeyID.MatchString(line) {
			kinds[AWSAccessKey] = true
		}
		if privateKey.MatchString(line) {
			kinds[PrivateKey] = true
		}
		if len(kinds) > 0 {
			held = append(held, line)
		}
		for k := range kinds {
			found[k] = true
		}
	}
	if len(found) == 0 {
		return Result{}
	}
	kinds := make([]string, 0, len(found))
	for k := range found {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	return Result{Kinds: kinds, Lines: held}
}

// assignmentKinds adds to kinds the kind of each assignment of a likely secret to a secret's
// name in line.
func assignmentKinds(line string, kinds map[string]bool) {
	pos := 0
	for pos < len(line) {
		loc := assignment.FindStringSubmatchIndex(line[pos:])
		if loc == nil {
			return
		}
		name := line[pos+loc[2] : pos+loc[3]]
		from := pos + loc[1]
		to, ok := valueEnd(line, from)
		if kind := nameKind(name); ok && kind != "" && looksSecret(line[from:to], name) {
			kinds[kind] = true
			pos = to
			continue
		}
		// Carry on after the name, so a value is scanned for an assignment of its own.
		pos += loc[3]
	}
}

// valueEnd is the end of the value that starts at line[from]: after its closing quote when it is
// quoted, or else at the first space or delimiter. ok is false when there is no value.
func valueEnd(line string, from int) (int, bool) {
	if from >= len(line) {
		return from, false
	}
	if q := line[from]; q == '"' || q == '\'' || q == '`' {
		for i := from + 1; i < len(line); i++ {
			switch line[i] {
			case '\\':
				i++
			case q:
				return i + 1, true
			}
		}
		return len(line), true // the line was cut before the closing quote
	}
	i := strings.IndexFunc(line[from:], func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`,;)}]"'<&`, r)
	})
	if i < 0 {
		return len(line), true
	}
	return from + i, i > 0
}

// nameKind is the kind of secret an assignment to name holds, or "" when the name is not a
// secret's. The name's last word decides, after a trailing "key" or "access key": DB_PASS,
// dbPassword, client_secret, AWS_SECRET_ACCESS_KEY, secretKey and api_token are names of secrets,
// while PASSWORD_MIN_LENGTH, TOKEN_URL and bypass are not. A CSRF token is not a secret.
func nameKind(name string) string {
	words := splitWords(name)
	if len(words) == 0 {
		return ""
	}
	for _, w := range words {
		if strings.Contains(w, "csrf") || strings.Contains(w, "xsrf") {
			return ""
		}
	}
	if n := len(words); n > 1 && words[n-1] == "key" {
		words = words[:n-1]
		if n := len(words); n > 1 && words[n-1] == "access" {
			words = words[:n-1]
		}
	}
	last := words[len(words)-1]
	if len(last) > len("key") {
		last = strings.TrimSuffix(last, "key") // secretkey
	}
	switch {
	case last == "pass", strings.HasSuffix(last, "password"), strings.HasSuffix(last, "passwd"):
		return Password
	case strings.HasSuffix(last, "secret"):
		return Secret
	case strings.HasSuffix(last, "token"):
		return Token
	}
	return ""
}

// splitWords is name's words in lower case, split at each character that is not a letter or
// digit and where a lower-case letter or digit meets an upper-case one, as in dbPassword.
func splitWords(name string) []string {
	var words []string
	var cur []rune
	var prev rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
		prev = r
	}
	flush()
	return words
}

// placeholders are values, in lower case, that stand for a secret rather than being one.
var placeholders = []string{
	"true", "false", "null", "none", "nil", "undefined", "required", "optional", "string", "env",
	"pass", "password", "passwd", "secret", "token", "redacted", "hidden", "empty",
}

// placeholderParts are parts of values, in lower case, that mark a placeholder.
var placeholderParts = []string{
	"changeme", "change_me", "change-me", "example", "placeholder", "your_", "your-", "yourpass",
	"redacted", "xxxx", "${", "{{", "#{", "%(", "%s",
}

// looksSecret reports whether the value v, as written after the assignment to name, is a
// literal that may be a real secret rather than a placeholder, template or code reference.
func looksSecret(v, name string) bool {
	quoted := false
	if q := v[0]; q == '"' || q == '\'' || q == '`' {
		quoted = true
		v = strings.TrimPrefix(v[1:], "…")
		if v != "" && v[len(v)-1] == q {
			v = v[:len(v)-1]
		}
	}
	v = strings.TrimSuffix(v, "…")
	if utf8.RuneCountInString(v) < minValue {
		return false
	}
	if strings.ContainsRune("$%{<[(@=*&#", rune(v[0])) {
		return false
	}
	lower := strings.ToLower(v)
	if slices.Contains(placeholders, lower) || strings.EqualFold(v, name) {
		return false
	}
	for _, p := range placeholderParts {
		if strings.Contains(lower, p) {
			return false
		}
	}
	if strings.Trim(v, v[:1]) == "" { // one character repeated, such as ********
		return false
	}
	// Unquoted, a call, a dotted reference or a YAML tag (!Ref, !vault) is code, not a value.
	if !quoted && (strings.ContainsAny(v, "()") || codeRef.MatchString(v) || v[0] == '!') {
		return false
	}
	return true
}
