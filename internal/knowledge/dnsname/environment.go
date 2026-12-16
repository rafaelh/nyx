package dnsname

import (
	"strings"
)

// nonProductionWords are the words that mark a name as a non-production environment's, such as
// qa in qa.example.com or uat2-portal.example.com.
var nonProductionWords = map[string]bool{
	"dev": true, "devel": true, "development": true,
	"test": true, "testing": true, "tst": true,
	"qa": true, "uat": true, "beta": true,
	"stage": true, "staging": true, "stg": true,
	"preprod": true, "nonprod": true, "pentest": true, "sandbox": true,
}

// NonProduction is the first word of name that marks a non-production environment, such as qa, uat,
// test, dev, beta, staging or pentest, or "" when none does. The words are those of the labels left
// of the registrable domain, split at hyphens and underscores, in lower case, with trailing digits
// removed: dev2-api.example.com is dev's, while developer.example.com and example-dev.com are
// neither. A word must match whole, as contest or latest is no test.
func NonProduction(name string) string {
	name = Normalise(name)
	own := name
	if reg, ok := ETLDPlusOne(name); ok {
		own = strings.TrimSuffix(strings.TrimSuffix(name, reg), ".")
	}
	if own == "" {
		return ""
	}
	for label := range strings.SplitSeq(own, ".") {
		for w := range strings.FieldsFuncSeq(label, func(r rune) bool { return r == '-' || r == '_' }) {
			if w = strings.TrimRight(w, "0123456789"); nonProductionWords[w] {
				return w
			}
		}
	}
	return ""
}
