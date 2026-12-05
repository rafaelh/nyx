// Package technology names the technologies an HTTP response shows, using Wappalyzer's
// fingerprints, and describes a named technology by its categories and CPE. It does no I/O: the
// fingerprints are embedded.
//
// A technology is written "name" or "name:version", as Wappalyzer names it, and a list of them
// is joined with ";".
package technology

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

// Sep joins a list of technologies.
const Sep = ";"

// fingerprints caches Wappalyzer loading per process.
var fingerprints = sync.OnceValues(wappalyzer.New)

// Ready reports why detection is off, or nil when it works: Detect finds nothing, and Describe
// knows nothing, when the fingerprints cannot be loaded.
func Ready() error {
	_, err := fingerprints()
	return err
}

// Detect names the technologies the header and body of one response show, sorted, each with
// the version Wappalyzer read after a colon.
func Detect(header map[string][]string, body []byte) []string {
	w, err := fingerprints()
	if err != nil {
		return nil
	}
	return slices.Sorted(maps.Keys(w.Fingerprint(header, body)))
}

// Split is the name and version of a technology; the version is "" when none was read.
func Split(tech string) (name, version string) {
	name, version, _ = strings.Cut(tech, ":")
	return name, version
}

// Merge joins lists of technologies as one sorted list, each named once: with the first version
// read for it, in the order given, or none when no list has one.
func Merge(lists ...[]string) []string {
	version := map[string]string{}
	for _, l := range lists {
		for _, t := range l {
			name, v := Split(t)
			if name == "" {
				continue
			}
			if old, ok := version[name]; !ok || old == "" {
				version[name] = v
			}
		}
	}
	out := make([]string, 0, len(version))
	for _, name := range slices.Sorted(maps.Keys(version)) {
		out = append(out, Join(name, version[name]))
	}
	return out
}

// Join is the technology called name, at version when it is not "".
func Join(name, version string) string {
	if version == "" {
		return name
	}
	return name + ":" + version
}

// Parse splits a stored ";"-joined list, dropping empty items.
func Parse(s string) []string {
	var out []string
	for t := range strings.SplitSeq(s, Sep) {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Info is what Wappalyzer knows of a technology.
type Info struct {
	Categories []string // in Wappalyzer's order
	// CPE is the technology's CPE 2.3 name, with the version filled in when one was read and
	// fits a CPE without escaping; "" when Wappalyzer has none.
	CPE string
}

// Describe is what Wappalyzer knows of the technology called name, read at version.
func Describe(name, version string) Info {
	w, err := fingerprints()
	if err != nil {
		return Info{}
	}
	fp, ok := w.GetCompiledFingerprints().Apps[name]
	if !ok {
		return Info{}
	}
	app := wappalyzer.AppInfoFromFingerprint(fp)
	return Info{Categories: app.Categories, CPE: withVersion(app.CPE, version)}
}

// cpeVersion is a version that a CPE 2.3 formatted string holds unescaped.
var cpeVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._]*$`)

// cpeVersionField is the index of the version in a CPE 2.3 formatted string split at colons:
// cpe:2.3:part:vendor:product:version:...
const cpeVersionField = 5

// withVersion is cpe with its version field set to version, when that field is "*" and the
// version needs no escaping.
func withVersion(cpe, version string) string {
	f := strings.Split(cpe, ":")
	if len(f) <= cpeVersionField || f[cpeVersionField] != "*" || !cpeVersion.MatchString(version) {
		return cpe
	}
	f[cpeVersionField] = version
	return strings.Join(f, ":")
}
