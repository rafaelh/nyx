package setup

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/palette"
)

// Every frame of a scripted session, at each colour depth and width, is compared byte for byte
// with the files under testdata/frames, so that a change to how setup draws its screen is seen.
// Update intentional changes with go test ./internal/setup/ -run 'TestFrames_' -update-frames.
var updateFrames = flag.Bool("update-frames", false, "rewrite the files under testdata/frames instead of comparing with them")

// frameDepths are the colour depths the frames are captured at, with the name of each in the
// golden file's name.
var frameDepths = []struct {
	name  string
	depth palette.Depth
}{
	{"none", palette.None},
	{"color16", palette.Color16},
	{"truecolor", palette.TrueColor},
}

// frameWidths are the terminal widths the frames are captured at: setup's narrowest and a wide
// one.
var frameWidths = []int{60, 100}

// frameHeight leaves the Keys tab taller than its body, so the position shows on the tab row.
const frameHeight = 20

// frameDay is the session's clock: within 90 days of the saved test record, so it shows.
var frameDay = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// frameBackend has a key on every kind of row: tested and recorded, set and untested, invalid,
// and blank; an invalid setting; a skip list with a problem; and threat data with its credit.
func frameBackend() *fakeBackend {
	b := newFake()
	b.info.Completion = "Tab completion: nyx completion zsh > ~/.zfunc/_nyx"
	withKey(b, "shodan", "abcdefghijklmnop")
	b.snap.Keys["virustotal"] = KeyState{
		Value:  config.Secret("Vt0123456789abcdefWXYZ"),
		Record: &KeyRecord{Result: RecordAccepted, Day: time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)},
	}
	b.snap.Keys["whoisxml"] = KeyState{Value: config.Secret("short"), Problem: "keys.whoisxml and keys.WhoisXML are both set"}
	b.snap.Settings["rate.dns"] = Value{Text: "0", Set: true, Default: "50", Problem: "must be at least 1"}
	b.snap.Settings["wordlist"] = Value{Text: "words.txt", Set: true, Default: "built-in (1000 words)", Relative: "Relative: resolves against the directory nyx runs from, e.g. /work/words.txt"}
	b.snap.Skip = []string{"ports"}
	b.snap.SkipProblems = []SkipProblem{{Entry: "crawl", Message: "unknown procedure"}}
	b.threat = []ThreatList{
		{Source: "spamhaus", List: "drop_v4", Date: "2026-10-21T17:56:44Z", Entries: 812, Downloaded: true, Copyright: "(c) 2026 The Spamhaus Project SLU", Terms: "https://www.spamhaus.org/drop/terms/"},
		{Source: "spamhaus", List: "drop_v6", Date: "2026-10-20T09:56:44Z", Entries: 93, Note: "the downloaded copy could not be read, so the built-in list is used"},
		{Source: "ipapi.is", List: "networks", Date: "2026-10-22", Entries: 637},
	}
	b.updateFn = func(context.Context) ThreatResult {
		return ThreatResult{Lists: []ThreatListResult{
			{Source: "spamhaus", List: "drop_v4", Date: "2026-11-01T09:30:00Z", Entries: 815, Downloaded: true, Copyright: "(c) 2026 The Spamhaus Project SLU", Terms: "https://www.spamhaus.org/drop/terms/", Outcome: ThreatUpdated, Text: "updated: 812 → 815 entries"},
			{Source: "spamhaus", List: "drop_v6", Date: "2026-10-20T09:56:44Z", Entries: 93, Outcome: ThreatFailed, Text: "failed: HTTP 503"},
		}}
	}
	return b
}

// frameRecorder keeps the frames of a session, each under the name of the step that drew it.
type frameRecorder struct {
	h  *th
	sb strings.Builder
}

// keep appends the frame the model draws now, with its cursor.
func (r *frameRecorder) keep(name string) {
	r.h.t.Helper()
	content, cur := r.h.m.viewCursor()
	at := "none"
	if cur != nil {
		at = fmt.Sprintf("%d,%d", cur.X, cur.Y)
	}
	fmt.Fprintf(&r.sb, "=== %s (cursor %s) ===\n%s\n", name, at, content)
}

// frameSession scripts a session that visits every tab, mode and dialog, and returns its frames.
func frameSession(t *testing.T, depth palette.Depth, width int) string {
	t.Helper()
	b := frameBackend()
	saves := 0
	b.saveFn = func(snap Snapshot, e Edits) (Snapshot, error) {
		saves++
		if saves == 1 {
			return Snapshot{}, ErrConflict
		}
		return b.applied(snap, e), nil
	}
	h := newTH(t, b, atSize(width, frameHeight), func(o *Options) {
		o.Depth = depth
		o.Now = func() time.Time { return frameDay }
		o.Switch = true
	})
	r := &frameRecorder{h: h}

	// Keys: browse, a key test under way and its result, a notice, and editing a key.
	r.keep("keys")
	h.press("down")
	test := h.press("t")
	r.keep("keys: a test under way")
	h.run(test)
	r.keep("keys: a test result")
	h.press("down", "down", "down", "down")
	r.keep("keys: scrolled")
	h.press("t")
	r.keep("keys: a notice")
	h.press("up", "up", "up", "up", "up", "enter")
	r.keep("keys: editing a key")
	h.typ("Qx7mP2vR9sT4wY6z")
	r.keep("keys: a key typed")
	h.press("enter")
	r.keep("keys: a key changed")

	// Settings: browse, editing a setting, and a value the backend rejects.
	h.press("right")
	r.keep("settings")
	h.press("enter")
	r.keep("settings: editing a setting")
	h.press("ctrl+u")
	h.typ("/srv/nyx/out")
	h.press("enter")
	r.keep("settings: a setting changed")
	b.checkFn = func(_, v string) (string, error) { return "", fmt.Errorf("%q is not a whole number", v) }
	h.press("down", "enter")
	h.typ("many")
	h.press("enter")
	r.keep("settings: a rejected value")
	h.press("esc")

	// A save refused while a value is invalid gives a notice of two lines.
	h.press("ctrl+s")
	r.keep("settings: a two-line notice")
	h.press("down", "down", "down", "x")
	r.keep("settings: an invalid setting cleared")
	h.goTo(0, 3)
	h.press("x")
	r.keep("keys: an invalid key cleared")

	// Skip: browse, toggle running and refreshing, and an entry that is not a procedure.
	h.press("right", "right")
	r.keep("skip")
	h.press("enter")
	r.keep("skip: toggled")
	h.press("down", "r")
	r.keep("skip: left out of the refresh")
	h.press("up")
	h.press("down", "down", "down", "down", "enter")
	r.keep("skip: a notice on a problem entry")
	h.press("x")
	r.keep("skip: a problem entry removed")

	// Threat data: browse, an update under way and its results.
	h.press("right")
	r.keep("threat data")
	update := h.press("enter")
	r.keep("threat data: an update under way")
	h.run(update)
	r.keep("threat data: an update's results")

	// The conflict dialog, a reload that finds problems, and the quit dialog.
	h.press("ctrl+s")
	r.keep("the conflict dialog")
	b.openErr = &FileError{Path: testPath, Problems: []string{
		"line 3: keys.shodan: not a string",
		"line 7: rate.per_host: must be at least 1",
		"line 9: unknown key colour",
		"line 11: unknown key retries",
		"line 12: unknown key timeout",
		"line 13: unknown key proxy",
		"line 14: unknown key user_agent",
		"line 15: unknown key depth",
		"line 16: unknown key workers",
	}}
	h.press("r")
	r.keep("the conflict dialog: a reload with problems")
	h.press("esc")
	r.keep("the conflict dialog closed")
	h.press("q")
	r.keep("the quit dialog")
	h.press("esc")

	// A terminal too small for setup, then large again.
	h.send(windowSize(width, minHeight-1))
	r.keep("too short")
	h.send(windowSize(minWidth-1, frameHeight))
	r.keep("too narrow")
	h.send(windowSize(1, frameHeight))
	r.keep("one column")
	h.send(windowSize(0, frameHeight))
	r.keep("no columns")
	h.send(windowSize(width, frameHeight))
	r.keep("large again")

	// A save that succeeds.
	h.press("ctrl+s")
	r.keep("saved")
	return r.sb.String()
}

func TestFrames_EverySetupScreenMatchesItsGolden(t *testing.T) {
	t.Parallel()
	for _, d := range frameDepths {
		for _, w := range frameWidths {
			name := fmt.Sprintf("%s-%d", d.name, w)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := frameSession(t, d.depth, w)
				path := filepath.Join("testdata", "frames", name+".txt")
				if *updateFrames {
					if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
						t.Fatal(err)
					}
					return
				}
				golden, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run with -update-frames to create it)", err)
				}
				if got != string(golden) {
					t.Errorf("%s differs from the recorded frames:\n%s", path, firstDifference(got, string(golden)))
				}
			})
		}
	}
}

// firstDifference names the first frame whose lines differ, with both versions of the line.
func firstDifference(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	frame := ""
	for i := range max(len(g), len(w)) {
		gl, wl := "", ""
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if strings.HasPrefix(wl, "=== ") {
			frame = wl
		}
		if gl != wl {
			return fmt.Sprintf("in %s, line %d\n got: %q\nwant: %q", frame, i+1, gl, wl)
		}
	}
	return "they differ"
}

// The session's frames are the same on every run, so a golden mismatch is a change of drawing.
func TestFrames_TheSessionIsTheSameOnEveryRun(t *testing.T) {
	t.Parallel()
	first := frameSession(t, palette.TrueColor, 60)
	if again := frameSession(t, palette.TrueColor, 60); again != first {
		t.Errorf("two runs of the session drew different frames:\n%s", firstDifference(again, first))
	}
	for _, d := range frameDepths {
		frames := frameSession(t, d.depth, 100)
		if has := strings.Contains(frames, "\x1b["); has != (d.depth != palette.None) {
			t.Errorf("at %s, the frames hold an escape sequence: %v", d.name, has)
		}
	}
}
