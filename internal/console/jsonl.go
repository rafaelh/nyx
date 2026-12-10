package console

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"sync"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/sanitize"
)

// JSONL writes events as JSON Lines in place of log lines, for a program following a run: one
// object per line, starting with "event" (the event's type) and "time" (UTC, RFC 3339), then the
// event's fields. It writes the events a Console with the same Min would show, and nothing after
// End, so the run_end line is always the last.
type JSONL struct {
	mu    sync.Mutex
	w     io.Writer
	min   Level
	clock func() time.Time
	ended bool
}

// NewJSONL writes to w the events at min and above. A nil clock means time.Now.
func NewJSONL(w io.Writer, min Level, clock func() time.Time) *JSONL {
	if clock == nil {
		clock = time.Now
	}
	return &JSONL{w: w, min: min, clock: clock}
}

// Emit writes an event a Console would show at j's level. String fields have terminal controls
// removed, as the JSON envelope's do; fields named event or time are dropped.
func (j *JSONL) Emit(ev Event) {
	if level, ok := eventLevel(ev); !ok || level < j.min {
		return
	}
	f := maps.Clone(ev.Fields)
	delete(f, "event")
	delete(f, "time")
	if f != nil {
		f = config.MapStrings(f, sanitize.Text).(map[string]any)
	}
	j.Write(ev.Type, f)
}

// Write writes one event of type event whatever its level, with body's JSON object members after
// event and time. A nil body writes no other members.
func (j *JSONL) Write(event string, body any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.write(event, body)
}

// End writes the run_end event with the process's exit code, once. Events after it are dropped.
func (j *JSONL) End(exitCode int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.write("run_end", map[string]any{"exit_code": exitCode})
	j.ended = true
}

// write encodes one line under j.mu. A body that does not encode as an object is left out, so
// the line still names its event.
func (j *JSONL) write(event string, body any) {
	if j.ended {
		return
	}
	var b bytes.Buffer
	b.WriteString(`{"event":`)
	_ = encodeTo(&b, event) // a string always encodes
	b.WriteString(`,"time":`)
	_ = encodeTo(&b, j.clock().UTC().Format(time.RFC3339Nano))
	if body != nil {
		var m bytes.Buffer
		if encodeTo(&m, body) == nil {
			if obj := bytes.TrimSpace(m.Bytes()); len(obj) > 2 && obj[0] == '{' {
				b.WriteByte(',')
				b.Write(obj[1 : len(obj)-1])
			}
		}
	}
	b.WriteString("}\n")
	_, _ = j.w.Write(b.Bytes())
}

// encodeTo appends v's JSON, leaving & < > as they are so URLs stay readable.
func encodeTo(b *bytes.Buffer, v any) error {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	b.Truncate(b.Len() - 1) // Encode's newline
	return nil
}
