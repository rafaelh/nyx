package console_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/console"
)

var jsonlTime = time.Date(2026, 12, 10, 1, 2, 3, 0, time.FixedZone("AEDT", 11*3600))

// Each event is one line: event and time first, then its fields in name order.
func TestJSONL_LineShape(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	j := console.NewJSONL(&b, console.Info, func() time.Time { return jsonlTime })
	j.Emit(console.Event{Type: "progress", Fields: map[string]any{
		"name": "ports", "unit": "ports", "done": int64(5), "total": int64(20), "listed": true}})
	want := `{"event":"progress","time":"2026-12-09T14:02:03Z","done":5,"listed":true,"name":"ports","total":20,"unit":"ports"}` + "\n"
	if b.String() != want {
		t.Errorf("got  %s\nwant %s", b.String(), want)
	}
}

// Events below the level, and types the log has no line for, are left out, as a Console would.
func TestJSONL_FollowsTheLogLevel(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	j := console.NewJSONL(&b, console.Warn, func() time.Time { return jsonlTime })
	j.Emit(console.Event{Type: "procedure", Fields: map[string]any{"name": "a", "state": "running"}})
	j.Emit(console.Event{Type: "debug", Fields: map[string]any{"message": "x"}})
	j.Emit(console.Event{Type: "unknown"})
	j.Emit(console.Event{Type: "procedure", Fields: map[string]any{"name": "a", "state": "failed"}})
	j.Emit(console.Event{Type: "warning", Fields: map[string]any{"message": "w"}})
	got := strings.Count(b.String(), "\n")
	if got != 2 || !strings.Contains(b.String(), `"state":"failed"`) || !strings.Contains(b.String(), `"event":"warning"`) {
		t.Errorf("got %d lines:\n%s", got, b.String())
	}
}

// Terminal controls are removed, a field cannot replace event or time, & stays readable, and a
// nil field map writes only event and time.
func TestJSONL_CleansFields(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	j := console.NewJSONL(&b, console.Info, func() time.Time { return jsonlTime })
	j.Emit(console.Event{Type: "found", Fields: map[string]any{
		"value": "a\x1b[31mb?x=1&y=2", "event": "spoof", "time": "never"}})
	j.Emit(console.Event{Type: "note"})
	want := `{"event":"found","time":"2026-12-09T14:02:03Z","value":"ab?x=1&y=2"}` + "\n" +
		`{"event":"note","time":"2026-12-09T14:02:03Z"}` + "\n"
	if b.String() != want {
		t.Errorf("got  %s\nwant %s", b.String(), want)
	}
}

// run_end is written once and is the last line: later events and a second End write nothing.
func TestJSONL_EndIsLast(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	j := console.NewJSONL(&b, console.Info, func() time.Time { return jsonlTime })
	j.Write("error", struct {
		Code string `json:"code"`
	}{"PARTIAL"})
	j.End(7)
	j.End(0)
	j.Emit(console.Event{Type: "warning", Fields: map[string]any{"message": "late"}})
	want := `{"event":"error","time":"2026-12-09T14:02:03Z","code":"PARTIAL"}` + "\n" +
		`{"event":"run_end","time":"2026-12-09T14:02:03Z","exit_code":7}` + "\n"
	if b.String() != want {
		t.Errorf("got  %s\nwant %s", b.String(), want)
	}
}
