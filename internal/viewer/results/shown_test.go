package results

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// noteKey is v's key, failing the test when it has none.
func noteKey(t *testing.T, v notes.Value) notes.Key {
	t.Helper()
	k, ok := v.Key()
	if !ok {
		t.Fatalf("%s has no key", labels([]notes.Value{v}))
	}
	return k
}

// A read gives the keys of the noted values its lines show: a row's, a TXT line's, a technologies
// heading's, a Changes row's and a URL's host, and not a value no line shows.
func TestRead_ShownHoldsWhatTheLinesShow(t *testing.T) {
	t.Parallel()
	res := mustRead(t, writeStatusDir(t, nil))
	for _, v := range []notes.Value{
		hostname("www.example.com"), hostname("txt.example.com"), tech("nginx"),
		hostname("changed.example.com"), hostname("implied.example.com"),
	} {
		if !res.Shown[noteKey(t, v)] {
			t.Errorf("Shown lacks %s, which a line shows", labels([]notes.Value{v}))
		}
	}
	if k := noteKey(t, hostname("nowhere.example.com")); res.Shown[k] {
		t.Errorf("Shown holds %q, which no line shows", k)
	}
}

// With no entry in notes.md there is nothing to find, so no keys are worked out.
func TestRead_NoShownWithoutAnEntry(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what, notes string // notes.md, or "" for none
	}{
		{"no notes.md", ""},
		{"a notes.md with only a preamble", "# Notes\n\nWritten by nyx view.\n"},
	} {
		dir := t.TempDir()
		write(t, dir, "subdomains.txt", "www.example.com\n")
		if c.notes != "" {
			write(t, dir, "notes.md", c.notes)
		}
		if res := mustRead(t, dir); len(res.Shown) != 0 {
			t.Errorf("%s: Shown holds %d keys, want none", c.what, len(res.Shown))
		}
	}
}

// Each read gives a new Shown: a later read neither changes an earlier one's nor shares it.
func TestReader_ShownIsNewOnEachRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rewrite(t, dir, "subdomains.txt", "www.example.com\n", at)
	write(t, dir, "notes.md", "# Notes\n\n## hostname www.example.com\n\nfirst\n\n## hostname later.example.com\n\nlater\n")
	www, later := noteKey(t, hostname("www.example.com")), noteKey(t, hostname("later.example.com"))
	var r Reader

	first := readWith(t, &r, dir)
	if !first.Shown[www] || first.Shown[later] {
		t.Fatalf("the first read's Shown = %v, want %q and not %q", first.Shown, www, later)
	}
	rewrite(t, dir, "subdomains.txt", "www.example.com\nlater.example.com\n", at.Add(time.Second))
	second := readWith(t, &r, dir)
	if !second.Shown[www] || !second.Shown[later] {
		t.Errorf("after a line was added, Shown = %v, want %q and %q", second.Shown, www, later)
	}
	if first.Shown[later] {
		t.Errorf("the second read changed the first read's Shown: %v", first.Shown)
	}

	added := notes.Key("hostname added.example.com")
	second.Shown[added] = true
	if third := readWith(t, &r, dir); third.Shown[added] {
		t.Errorf("a key added to one read's Shown is in the next read's: %v", third.Shown)
	}
}

// A read that reuses a tab whose files haven't changed leaves its sections as they were, while
// they are being drawn: run with -race to catch a write.
func TestReader_ShownLeavesReusedTabsAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for file, rows := range statusFiles {
		rewrite(t, dir, file, schemaCSV(t, file, rows...), at)
	}
	rewrite(t, dir, "subdomains.txt", "txt.example.com\n", at)
	write(t, dir, "notes.md", statusNotes)
	var r Reader
	first := readWith(t, &r, dir)
	before := fmt.Sprintf("%+v", first.Tabs)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			draw(first.Tabs)
		}
	})
	var again Results
	for range 3 {
		again = readWith(t, &r, dir)
	}
	close(stop)
	wg.Wait()

	if got, want := versions(again), versions(first); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("a read of unchanged files gave the Versions %v, want the tabs it gave before %v", got, want)
	}
	if after := fmt.Sprintf("%+v", first.Tabs); after != before {
		t.Errorf("reading again changed the sections of a reused tab:\nbefore %s\n after %s", before, after)
	}
	if len(again.Shown) == 0 {
		t.Error("the reads gave no Shown, want the keys their lines show")
	}
}

// draw reads every part of tabs a frame reads, as the viewer does while a read runs.
func draw(tabs []Tab) int {
	n := 0
	for _, tab := range tabs {
		for _, sec := range tab.Sections {
			n += len(sec.File) + len(sec.Problem)
			for _, c := range sec.Header {
				n += len(c.Text) + c.Width
			}
			for _, row := range sec.Rows {
				for _, c := range row {
					n += len(c.Text) + c.Width
				}
			}
			for _, h := range sec.Haystack {
				n += len(h)
			}
			for _, g := range sec.Groups {
				n += len(g.Value.Text) + len(g.Note) + len(g.Tag) + len(g.Rows)
				for _, ri := range g.Rows {
					n += ri
				}
			}
		}
	}
	return n
}
