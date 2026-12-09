package config

import (
	"fmt"
	"strings"
)

// userAgentProblem says why s is not a User-Agent as RFC 9110 defines it, or returns "" when it
// is one: a product (a name, optionally followed by / and a version), then any number of further
// products and comments in parentheses, each after a space. textKind has already checked that s
// is printable ASCII without surrounding spaces.
func userAgentProblem(s string) string {
	if strings.HasPrefix(s, "(") {
		return "must start with a product, such as nyx/1.0, not a comment"
	}
	for first := true; s != ""; first = false {
		if !first {
			rest := strings.TrimLeft(s, " ")
			if rest == s {
				return unexpected(s[0])
			}
			s = rest
		}
		var n int
		var msg string
		if s[0] == '(' {
			n, msg = commentLen(s)
		} else {
			n, msg = productLen(s)
		}
		if msg != "" {
			return msg
		}
		s = s[n:]
	}
	return ""
}

// productLen is the length of the product that starts s: a token, then / and a version token.
func productLen(s string) (int, string) {
	n := tokenLen(s)
	if n == 0 {
		if s[0] == '/' {
			return 0, "has a / with no product name before it"
		}
		return 0, unexpected(s[0])
	}
	if n < len(s) && s[n] == '/' {
		v := tokenLen(s[n+1:])
		if v == 0 {
			return 0, "has a / with no version after it"
		}
		n += 1 + v
	}
	return n, ""
}

// commentLen is the length of the comment that starts s, which may hold nested comments and
// characters escaped with a backslash.
func commentLen(s string) (int, string) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // the escaped character, whatever it is
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1, ""
			}
		}
	}
	return 0, "has a ( without a matching )"
}

// tokenLen is the length of the run of token characters that starts s.
func tokenLen(s string) int {
	for i := range len(s) {
		if !isTokenChar(s[i]) {
			return i
		}
	}
	return len(s)
}

// isTokenChar is whether c may appear in an RFC 9110 token, such as a product name or version.
func isTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// unexpected explains c, found where a product, a comment or the space before one should be.
func unexpected(c byte) string {
	switch c {
	case ')':
		return "has a ) without a matching ("
	case '(':
		return "needs a space before each comment in parentheses"
	case '/':
		return "has a product with more than one /"
	}
	return fmt.Sprintf("can have %q only inside a comment in parentheses", c)
}
