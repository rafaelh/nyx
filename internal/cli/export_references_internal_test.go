package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// A time is exported in UTC, cut to the millisecond, with three digits and a Z.
func TestExportTime(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("x", 10*3600)
	for _, c := range []struct {
		in   time.Time
		want string
	}{
		{time.Time{}, ""},
		{time.Date(2026, 11, 1, 12, 0, 0, 1999999, time.UTC), "2026-11-01T12:00:00.001Z"},
		{time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), "2026-11-01T12:00:00.000Z"},
		{time.Date(2026, 11, 1, 22, 0, 0, 999999999, zone), "2026-11-01T12:00:00.999Z"},
	} {
		if got := exportTime(c.in); got != c.want {
			t.Errorf("exportTime(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// References never show the ID, sort by sent time then destination then JSON, clean every string and leave out each field a request does not have.
func TestExportReferences(t *testing.T) {
	t.Parallel()
	x := &exporter{red: config.NewRedactor("tok_1")}
	at := time.Date(2026, 11, 1, 12, 0, 0, 5_000_000, time.UTC)
	reqs := []egress.RequestRecord{
		{ID: "d", Type: "http", Address: "203.0.113.5", Port: 80, URL: "http://b/", SentAt: at},
		{ID: "a", Type: "dns", Address: "203.0.113.9", Port: 53, Transport: "udp", Name: "b.", RecordType: "A", SentAt: at},
		{ID: "c", Type: "http", Address: "203.0.113.5", Port: 80, URL: "http://a/", SentAt: at},
		{ID: "e", Type: "http", Address: "203.0.113.5", Port: 80, URL: "http://a/", SentAt: at.Add(-time.Second)},
		{ID: "f", Type: "http", Address: "203.0.113.5", Port: 80, URL: "http://x/\x1b[31m?k=tok_1", SentAt: at.Add(time.Second),
			OpenedAt: at, Outcome: "refused", RequestID: "r1"},
	}
	got := x.exportReferences(reqs)
	var lines []string
	for _, r := range got {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	want := []string{
		`{"type":"http","address":"203.0.113.5","port":80,"url":"http://a/","sent_at":"2026-11-01T11:59:59.005Z"}`,
		`{"type":"dns","address":"203.0.113.9","port":53,"transport":"udp","name":"b.","record_type":"A","sent_at":"2026-11-01T12:00:00.005Z"}`,
		`{"type":"http","address":"203.0.113.5","port":80,"url":"http://a/","sent_at":"2026-11-01T12:00:00.005Z"}`,
		`{"type":"http","address":"203.0.113.5","port":80,"url":"http://b/","sent_at":"2026-11-01T12:00:00.005Z"}`,
		`{"type":"http","address":"203.0.113.5","port":80,"url":"http://x/?k=****","opened_at":"2026-11-01T12:00:00.005Z","sent_at":"2026-11-01T12:00:01.005Z","outcome":"refused","request_id":"r1"}`,
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d references, want %d:\n%s", len(lines), len(want), strings.Join(lines, "\n"))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("reference %d =\n%s\nwant\n%s", i, lines[i], want[i])
		}
	}
	for _, l := range lines {
		if strings.Contains(l, `"id"`) {
			t.Errorf("%s shows the internal ID", l)
		}
	}
}

// Requests sent within the same millisecond, such as a redirect's hops, keep the order they were
// sent in, though their exported times are the same.
func TestExportReferences_SameMillisecond(t *testing.T) {
	t.Parallel()
	x := &exporter{red: config.NewRedactor()}
	at := time.Date(2026, 11, 1, 12, 0, 0, 5_000_000, time.UTC)
	got := x.exportReferences([]egress.RequestRecord{
		{ID: "b", Type: "http", Address: "203.0.113.5", Port: 80, URL: "http://a/", SentAt: at.Add(200 * time.Microsecond)},
		{ID: "a", Type: "http", Address: "203.0.113.5", Port: 80, URL: "http://z/", SentAt: at.Add(100 * time.Microsecond)},
	})
	if len(got) != 2 || got[0].URL != "http://z/" || got[1].URL != "http://a/" {
		t.Errorf("references = %+v, want http://z/ then http://a/", got)
	}
	if got[0].SentAt != got[1].SentAt {
		t.Errorf("sent_at %q and %q differ, want both cut to the same millisecond", got[0].SentAt, got[1].SentAt)
	}
}
