// Package level ranks the levels nyx rates by: a finding's severity and a candidate's
// confidence are each high, medium or low.
package level

import (
	"slices"
	"strings"
)

// The levels, highest first.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Levels are the levels, highest first; a level's index is its Rank.
var Levels = []string{High, Medium, Low}

// Other is the Rank of a value that is not a level, after every level.
const Other = 3

// Rank orders v, in any case, as a risk file a person adds may write "High": high is 0,
// medium 1, low 2 and any other value Other.
func Rank(v string) int {
	if i := slices.Index(Levels, strings.ToLower(v)); i >= 0 {
		return i
	}
	return Other
}

// Of is v as a level, in lower case, and whether it is one.
func Of(v string) (string, bool) {
	if r := Rank(v); r != Other {
		return Levels[r], true
	}
	return "", false
}
