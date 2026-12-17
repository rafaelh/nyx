package results

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// A row of changes.csv names its value in key, a raw record key, whose meaning kind decides. The
// viewer can't import the packages that define the kinds and their keys (recon/kinds and
// recon/analysis/findings depend on the state database), so this file reads each kind's key by
// hand, as a row of the file the kind describes, and RowOffers runs on that row. Its test in
// changes_crosscheck_test.go checks every change label has a case, and makes the joined, port and
// finding keys with those packages' own code, so that their decoding can't drift from them. The
// keys of the other kinds are written by hand there.

// changeOffers are the values the row of the changes.csv section sec offers: those of its key
// read as a row of the file its kind describes. A kind that names no value, a kind this file
// doesn't know and a key that doesn't read as one offer nothing. It offers no technologies, as
// the key names none.
func changeOffers(sec Section, row []Cell) []notes.Value {
	kind, key := sec.Value(row, "kind"), sec.Value(row, "key")
	var set offerSet
	switch kind {
	case "hostname", "candidate", "excluded", "unresolved name", "email posture", "address", "netblock":
		if v, ok := notes.Classify(key, ""); ok {
			set.add(v)
		}
	case "open port":
		set.add(syntheticOffers("open-ports.csv", portColumns(key))...)
	case "web service":
		set.add(syntheticOffers("web-services.csv", [][2]string{{"url", key}})...)
	case "certificate": // "<service url>|<subject>|<issuer>|<expiry>"
		url, _, _ := strings.Cut(key, "|")
		set.add(syntheticOffers("web-services.csv", [][2]string{{"url", url}})...)
	case "url":
		set.add(syntheticOffers("urls.csv", [][2]string{{"url", key}})...)
	case "resolution", "historical address":
		parts := strings.SplitN(key, "|", 3)
		if len(parts) == 3 {
			set.add(syntheticOffers(ResolutionsFile, [][2]string{{"name", parts[0]}, {"type", parts[1]}, {"value", parts[2]}})...)
		}
	case "third party":
		parts := strings.SplitN(key, "|", 3)
		if len(parts) == 3 {
			set.add(syntheticOffers("third-parties.csv", [][2]string{{"root", parts[0]}, {"mechanism", parts[1]}, {"domain", parts[2]}})...)
		}
	case "finding":
		file, cols := findingColumns(key, sec.Value(row, "severity"))
		set.add(syntheticOffers(file, cols)...)
	}
	return set.out
}

// syntheticOffers are the values the row of the file called file with the given columns offers,
// with no technologies. Nothing is offered when cols is empty.
func syntheticOffers(file string, cols [][2]string) []notes.Value {
	if len(cols) == 0 {
		return nil
	}
	header := make([]Cell, len(cols))
	row := make([]Cell, len(cols))
	for i, c := range cols {
		header[i], row[i] = cell(c[0]), cell(c[1])
	}
	return RowOffers(Section{File: file, Format: CSV, Header: header}, row, Technologies{})
}

// portColumns are the ip and port columns of open-ports.csv for an "ip:port" or "[ip]:port" key,
// or none when the key isn't one.
func portColumns(key string) [][2]string {
	ap, err := netip.ParseAddrPort(key)
	if err != nil {
		return nil
	}
	return [][2]string{{"ip", ap.Addr().String()}, {"port", strconv.Itoa(int(ap.Port()))}}
}

// findingColumns are the file and columns of the risk-file row a finding's record key
// ("<category>|<rest>") describes, as the findings package reads a finding no longer derived from
// its key alone. severity is the change's, which tells an unattributed bucket that is a finding
// from one that is not. No file is returned for an unknown category.
func findingColumns(key, severity string) (file string, cols [][2]string) {
	category, rest, _ := strings.Cut(key, "|")
	typ, target, _ := strings.Cut(rest, "|")
	file = schema.RiskFile(category)
	switch category {
	case "takeover":
		return file, [][2]string{{"target", rest}}
	case "origin-exposure":
		host, addr, _ := strings.Cut(rest, "|")
		return file, [][2]string{{"hostname", host}, {"address", addr}}
	case "eol-software":
		// An older engagement's key starts with the finding's type; a current one has none.
		var cols [][2]string
		if typ == "eol" || typ == "eol-approaching" {
			cols, rest = [][2]string{{"type", typ}}, target
		}
		target, product, _ := strings.CutLast(rest, "|") // the target may hold a "|"
		return file, append(cols, [2]string{"target", target}, [2]string{"product", product})
	case "abusive-network":
		return file, [][2]string{{"ip", rest}}
	case "threatfox":
		return file, [][2]string{{"asset", target}}
	case "exposure":
		return file, [][2]string{{"hostname", target}}
	case "wildcard":
		return file, [][2]string{{"zone", rest}}
	case "same-page":
		return file, [][2]string{{"hostname", target}}
	case "shared-certificate":
		return file, [][2]string{{"wildcard", target}}
	case "storage", "certificates", "web-posture", "code-secret":
		return file, [][2]string{{"url", target}}
	case "sensitive-paths":
		return file, [][2]string{{"path", typ}, {"url", target}}
	case "email", "dns":
		return file, [][2]string{{"root", target}}
	case "ports":
		return file, portColumns(target)
	case "storage-unattributed":
		return "storage-unattributed.csv", [][2]string{{"url", target}, {"severity", severity}}
	}
	return "", nil
}
