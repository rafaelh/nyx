// Package notes holds the notes a reviewer writes about the values nyx found: their kinds and
// values, the canonical key two values compare by, reading and writing notes.md, and saving one
// note. It does no terminal work.
package notes

import "strings"

// Kind is what sort of value a note is about.
type Kind int

// The kinds of value a note can be about. The zero Kind is none.
const (
	Hostname Kind = iota + 1
	IP
	IPPort
	URL
	Finding
	Technology
	ASN
	Netblock
)

// kindWords are the kinds' words, indexed by Kind.
var kindWords = [...]string{
	Hostname:   "hostname",
	IP:         "IP",
	IPPort:     "IP:port",
	URL:        "URL",
	Finding:    "finding",
	Technology: "technology",
	ASN:        "ASN",
	Netblock:   "netblock",
}

// String is the kind's word as the viewer shows it and notes.md writes it: hostname, IP, IP:port,
// URL, finding, technology, ASN or netblock. The zero Kind, and one this nyx doesn't know, is "".
func (k Kind) String() string {
	if k < 1 || int(k) >= len(kindWords) {
		return ""
	}
	return kindWords[k]
}

// ParseKind is the kind whose word is word, ignoring case, and false when word is none of them.
func ParseKind(word string) (Kind, bool) {
	for k := Hostname; int(k) < len(kindWords); k++ {
		if strings.EqualFold(word, kindWords[k]) {
			return k, true
		}
	}
	return 0, false
}
