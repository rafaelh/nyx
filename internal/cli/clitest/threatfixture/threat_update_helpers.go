package threatfixture

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress/egresstest/threatfeed"
	"github.com/rafaelh/nyx/internal/threatdata"
	"github.com/rafaelh/nyx/internal/threatdata/abusive"
	"github.com/rafaelh/nyx/internal/threatdata/spamhaus"
	tdt "github.com/rafaelh/nyx/internal/threatdata/threatdatatest"
)

// The files an update keeps in the threat-data directory.
const (
	SpamhausData    = "spamhaus.jsonl"
	IpapiData       = "ipapi.json"
	tdSpamhausState = "spamhaus.state.json"
	tdIpapiState    = "ipapi.state.json"
)

// ListNames are the five lists, in the order the update reports them.
var ListNames = []string{spamhaus.ListV4, spamhaus.ListV6, spamhaus.ListASN, threatdata.ListNetworks, threatdata.ListASNs}

// tdBundle preserves list bytes after source markers in a downloaded bundle.
func Bundle(f threatfeed.SpamhausFiles) []byte { return spamhaus.Bundle(f.V4, f.V6, f.Asn) }

// IpapiAt is an ipapi.is copy dated date: 80 networks and 20 ASNs, from the given first entry.
func IpapiAt(date time.Time, from int) abusive.Snapshot {
	return tdt.GenSnapshot(threatfeed.Day(date), from, 80, threatfeed.Day(date), from, 20)
}

// tdIpapiFile constructs downloaded snapshot JSON.
func IpapiFile(s abusive.Snapshot) []byte {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err) // the fixture's own types always marshal
	}
	return b
}

// BuiltIn combines fixed Spamhaus/ipapi fixtures at d0 starting from entry zero.
func BuiltIn(d0 time.Time) (*threatdata.BuiltIn, error) {
	l, err := spamhaus.ParseBundle(Bundle(threatfeed.SpamhausAt(d0, 0)))
	if err != nil {
		return nil, fmt.Errorf("the built-in Spamhaus lists: %w", err)
	}
	return &threatdata.BuiltIn{Spamhaus: l, Ipapi: IpapiAt(d0, 0)}, nil
}

// FirstPath is the path of a source's first list. It panics on an unknown source, so a slip in a
// test cannot quietly check the other source.
func FirstPath(source string) string {
	return bySource(source, threatfeed.PathV4, threatfeed.PathNetworks)
}

// StateFile is the name of a source's state file. It panics on an unknown source.
func StateFile(source string) string {
	return bySource(source, tdSpamhausState, tdIpapiState)
}

// bySource is forSpamhaus or forIpapi, whichever source names.
func bySource(source, forSpamhaus, forIpapi string) string {
	switch source {
	case threatdata.Spamhaus:
		return forSpamhaus
	case threatdata.Ipapi:
		return forIpapi
	}
	panic(fmt.Sprintf("threatfixture: unknown threat-data source %q", source))
}

// State is a source's state file.
type State struct {
	LastResponse *time.Time `json:"last_response"`
	LastChecked  *time.Time `json:"last_checked"`
}

// ReadState reads a source's state file in dir; the zero state when there is none.
func ReadState(t *testing.T, dir, source string) State {
	t.Helper()
	var s State
	b, err := os.ReadFile(filepath.Join(dir, StateFile(source)))
	if errors.Is(err, fs.ErrNotExist) {
		return s
	}
	if err != nil {
		t.Errorf("%s's state: %v", source, err)
		return s
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Errorf("%s's state %q: %v", source, b, err)
	}
	return s
}

// Write writes a file of mode 0600 in dir, creating dir.
func Write(t *testing.T, dir, name string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}
