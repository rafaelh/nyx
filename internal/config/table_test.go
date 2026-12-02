package config

import (
	"testing"

	"github.com/spf13/pflag"
)

// Each row of the settings table has its own key and flag, and RegisterFlags registers the
// table's flags, in its order, and no others.
func TestTable(t *testing.T) {
	t.Parallel()
	keys, flags := map[string]bool{}, map[string]bool{}
	for _, sp := range table {
		if sp.key == "" || sp.flag == "" || sp.usage == "" || sp.kind == nil {
			t.Errorf("incomplete row %+v", sp)
		}
		if keys[sp.key] || flags[sp.flag] {
			t.Errorf("row %s (--%s) repeats a key or flag", sp.key, sp.flag)
		}
		keys[sp.key], flags[sp.flag] = true, true
	}
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	fs.SortFlags = false
	RegisterFlags(fs)
	var got []string
	fs.VisitAll(func(f *pflag.Flag) { got = append(got, f.Name) })
	if len(got) != len(table) {
		t.Fatalf("%d flags registered for %d rows", len(got), len(table))
	}
	for i, sp := range table {
		if got[i] != sp.flag {
			t.Errorf("flag %d is --%s, want --%s", i, got[i], sp.flag)
		}
	}
}

// A setting loaded from its own default text is the default, so the table's default, its text
// and its parsing agree.
func TestTableDefaultsRoundTrip(t *testing.T) {
	t.Parallel()
	d := Defaults()
	for _, sp := range table {
		if _, isPath := sp.kind.(pathKind); isPath {
			continue // the file paths are checked by reading the files
		}
		text := sp.kind.text(d)
		fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
		RegisterFlags(fs)
		var args []string
		if _, toggle := sp.kind.(toggleKind); !toggle && text != "" {
			args = []string{"--" + sp.flag + "=" + text}
		}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		s, err := Load(fs, "", nil)
		if err != nil {
			t.Errorf("%s from %q: %v", sp.key, text, err)
		} else if got := sp.kind.text(s); got != text {
			t.Errorf("%s: %q loads as %q", sp.key, text, got)
		}
	}
}
