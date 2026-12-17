package notes

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/rafaelh/nyx/internal/knowledge/weburl"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// NewValue is text as a value of kind k in nyx's usual form, or the reason it isn't a value of
// that kind. A finding's text is "<category> <asset>", with the category in lower case and the
// asset in the form its category's findings file writes. It refuses text that holds a line break
// (CR, LF or a Unicode line or paragraph separator), isn't valid UTF-8, or that sanitize.Text
// would change, as an escape or a bidi control in a heading would be drawn as something other
// than it is written.
func NewValue(k Kind, text string) (Value, error) {
	if k.String() == "" {
		return Value{}, errors.New("the kind isn't one nyx knows")
	}
	if strings.ContainsAny(text, "\r\n\u2028\u2029") {
		return Value{}, errors.New("a value is one line")
	}
	if !utf8.ValidString(text) {
		return Value{}, errors.New("the value isn't valid UTF-8")
	}
	if sanitize.Text(text) != text {
		return Value{}, errors.New("the value holds a control or bidi character")
	}
	text = strings.TrimSpace(text)

	var s string
	var ok bool
	switch k {
	case Hostname:
		s, ok = hostnameKey(text)
	case IP:
		s, ok = ipKey(text)
	case IPPort:
		s, ok = ipPortKey(text)
	case URL:
		s, ok = weburl.NormaliseURL(text)
	case Finding:
		return newFinding(text)
	case Technology:
		s, ok = newTechnology(text)
	case ASN:
		s, ok = asnKey(text)
	case Netblock:
		s, ok = netblockKey(text)
	}
	if !ok {
		return Value{}, fmt.Errorf("%q isn't a valid %s", text, k)
	}
	return checked(Value{k, s})
}

// checked is v, or the error checkValue gives when v couldn't be written and read back.
func checked(v Value) (Value, error) {
	if err := checkValue(v); err != nil {
		return Value{}, err
	}
	return v, nil
}

// newTechnology is the technology's name, or its name and version as "name:version", each
// trimmed and keeping case, as technologies.csv gives them. A name is required.
func newTechnology(text string) (string, bool) {
	name, version := splitTechnology(text)
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if name == "" {
		return "", false
	}
	if version == "" {
		return name, true
	}
	return name + ":" + version, true
}

// newFinding is a finding value: its known category in lower case, then its asset in the form of
// the category's findings file.
func newFinding(text string) (Value, error) {
	category, asset := splitFinding(text)
	if !knownCategory(category) {
		return Value{}, fmt.Errorf("%q isn't a finding category nyx knows", category)
	}
	var s string
	var ok bool
	switch category {
	case "takeover":
		if s, ok = hostnameKey(asset); !ok && asset != "" && !strings.ContainsAny(asset, " \t") {
			s, ok = asset, true
		}
	case "web-posture", "certificates", "sensitive-paths":
		s, ok = Origin(asset)
	case "email", "dns", "exposure", "wildcard", "same-page":
		s, ok = hostnameKey(asset)
	case "shared-certificate":
		s, ok = wildcardNameKey(asset)
	case "ports":
		s, ok = ipPortKey(asset)
	case "eol-software":
		if s, ok = ipPortKey(asset); !ok {
			s, ok = Origin(asset)
		}
	case "origin-exposure":
		s, ok = pairAssetKey(asset)
	case "abusive-network":
		s, ok = ipKey(asset)
	case "threatfox":
		if s, ok = ipKey(asset); !ok {
			s, ok = hostnameKey(asset)
		}
	case "storage", "code-secret":
		if s, ok = weburl.NormaliseURL(asset); !ok && asset != "" {
			s, ok = asset, true
		}
	}
	if !ok {
		return Value{}, fmt.Errorf("%q isn't a valid asset for a %s finding", asset, category)
	}
	return checked(Value{Finding, category + " " + s})
}
