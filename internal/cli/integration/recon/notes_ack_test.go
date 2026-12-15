package recon_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/viewer/notes"
)

// ackResult is the JSON envelope of nyx recon notes ack and unack.
type ackResult struct {
	Data struct {
		Status   *string `json:"status"`
		Findings []struct {
			Kind   string `json:"kind"`
			Value  string `json:"value"`
			Action string `json:"action"`
		} `json:"findings"`
		NoValue int `json:"without_note_value"`
	} `json:"data"`
	Meta struct {
		Engagement string `json:"engagement"`
		Count      int    `json:"count"`
	} `json:"meta"`
}

// ackRun runs nyx recon notes <verb> --json on assetQWorld and decodes its answer.
func ackRun(t *testing.T, h *clitest.Harness, verb string, args ...string) ackResult {
	t.Helper()
	full := append([]string{"recon", "notes", verb, "--json", "--output-dir", h.OutputDir, "-e", assetQEng}, args...)
	if code := h.Run(full...); code != 0 {
		t.Fatalf("nyx recon notes %s %q: exit %d\nstderr %s", verb, args, code, h.Stderr.String())
	}
	var r ackResult
	if err := json.Unmarshal(h.Stdout.Bytes(), &r); err != nil {
		t.Fatalf("nyx recon notes %s: %v\n%s", verb, err, h.Stdout.String())
	}
	return r
}

// ackActions are the values and actions of an ack answer, as "<value> <action>", sorted.
func ackActions(r ackResult) []string {
	var out []string
	for _, f := range r.Data.Findings {
		out = append(out, f.Value+" "+f.Action)
	}
	return clitest.Sorted(out)
}

// ackPortValues are the note values of assetQWorld's ports findings, sorted, each with suffix.
func ackPortValues(suffix string) []string {
	var out []string
	for _, a := range []string{assetQAddr + ":3389", assetQAddr6 + ":3389", assetQAddr7 + ":23", assetQAddr9 + ":3389"} {
		out = append(out, "ports "+a+suffix)
	}
	return clitest.Sorted(out)
}

// ack chooses findings by the findings filters and writes a status line, then a reason, to each
// one's note. nyx recon findings then leaves them out and counts them, --include-acknowledged
// lists them with their status, and running ack again changes nothing.
func TestNotesAck_HidesChosenFindings(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	r := ackRun(t, h, "ack", "--category", "ports", "--status", "in-progress", "--reason", "Firewall change CHG-12")
	if r.Data.Status == nil || *r.Data.Status != "in-progress" || r.Meta.Count != 4 || r.Meta.Engagement != assetQEng {
		t.Errorf("ack answered status %v, count %d, engagement %q", r.Data.Status, r.Meta.Count, r.Meta.Engagement)
	}
	if got, want := ackActions(r), ackPortValues(" created"); !slices.Equal(got, want) {
		t.Errorf("ack did\n %q\nwant\n %q", got, want)
	}
	f := notes.Parse([]byte(h.ReadOut(assetQEng, notes.FileName)))
	e, ok := f.Lookup(notes.Value{Kind: notes.Finding, Text: "ports " + assetQAddr + ":3389"})
	if want := "status: in-progress\n\nFirewall change CHG-12"; !ok || e.Text != want {
		t.Errorf("the note is %q, want %q", e.Text, want)
	}

	env := assetQJSON(t, h, "findings", "-e", assetQEng)
	for _, fd := range assetQList(t, env.Data, assetQFieldFindings) {
		if assetQStr(fd, assetQFieldCategory) == "ports" {
			t.Errorf("findings lists the acknowledged %s", assetQFinding(fd))
		}
	}
	if got := env.Data["acknowledged_hidden"]; got != json.Number("4") {
		t.Errorf("acknowledged_hidden = %v, want 4 (the four ports findings)", got)
	}
	out := assetQText(t, h, "findings", "-e", assetQEng)
	if !strings.Contains(out, "4 findings acknowledged by a note are left out; --include-acknowledged lists them.") {
		t.Errorf("the findings text does not say that four are left out:\n%s", out)
	}

	env = assetQJSON(t, h, "findings", "-e", assetQEng, "--include-acknowledged")
	ports := 0
	for _, fd := range assetQList(t, env.Data, assetQFieldFindings) {
		want := ""
		if assetQStr(fd, assetQFieldCategory) == "ports" {
			want, ports = "in-progress", ports+1
		}
		if got := assetQStr(fd, "acknowledged"); got != want {
			t.Errorf("%s: acknowledged = %q, want %q", assetQFinding(fd), got, want)
		}
	}
	if ports != 4 || env.Data["acknowledged_hidden"] != json.Number("0") {
		t.Errorf("--include-acknowledged lists %d ports findings and hides %v, want 4 and 0", ports, env.Data["acknowledged_hidden"])
	}
	out = assetQText(t, h, "findings", "-e", assetQEng, "--include-acknowledged")
	if !strings.Contains(out, "medium ports risky-port port 3389 (3 assets, 3 noted, 3 acknowledged)") {
		t.Errorf("the grouped text does not count the acknowledged findings:\n%s", out)
	}
	out = assetQText(t, h, "findings", "-e", assetQEng, "--include-acknowledged", "--ungrouped")
	if !strings.Contains(out, "(acknowledged: in-progress)") {
		t.Errorf("the ungrouped text does not mark the acknowledged findings:\n%s", out)
	}

	r = ackRun(t, h, "ack", "--category", "ports", "--status", "in-progress", "--reason", "Firewall change CHG-12")
	if got, want := ackActions(r), ackPortValues(" unchanged"); !slices.Equal(got, want) {
		t.Errorf("ack again did\n %q\nwant\n %q", got, want)
	}
}

// ack keeps what a note already says and replaces its status; unack removes the status and keeps
// the text, or deletes a note that held only the status. One finding can be named by its value,
// with or without the word finding.
func TestNotesAck_KeepsTextAndUnacks(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	notesQWrite(t, h, assetQEng, notesQFile(notesQEntry{"finding email " + assetQEng, notesQChanged, "status: accepted\n\nThe client knows."}))
	email := notes.Value{Kind: notes.Finding, Text: "email " + assetQEng}
	port := "ports " + assetQAddr6 + ":3389"

	if env := assetQJSON(t, h, "findings", "-e", assetQEng); env.Data["acknowledged_hidden"] != json.Number("3") {
		t.Errorf("a status line written by hand hides %v findings, want the 3 email findings", env.Data["acknowledged_hidden"])
	}
	r := ackRun(t, h, "ack", "finding", "email "+assetQEng, "--status", "false-positive")
	if got := ackActions(r); !slices.Equal(got, []string{"email " + assetQEng + " updated"}) {
		t.Errorf("ack did %q", got)
	}
	r = ackRun(t, h, "ack", port)
	if got := ackActions(r); !slices.Equal(got, []string{port + " created"}) || *r.Data.Status != "accepted" {
		t.Errorf("ack did %q with status %s, want it created as accepted", got, *r.Data.Status)
	}
	f := notes.Parse([]byte(h.ReadOut(assetQEng, notes.FileName)))
	if e, _ := f.Lookup(email); e.Text != "status: false-positive\n\nThe client knows." {
		t.Errorf("the email note is %q", e.Text)
	}

	r = ackRun(t, h, "unack", "--category", "email", "--category", "ports")
	if r.Data.Status != nil {
		t.Errorf("unack answered status %q, want null", *r.Data.Status)
	}
	want := clitest.Sorted([]string{"email " + assetQEng + " updated", port + " deleted",
		"ports " + assetQAddr + ":3389 none", "ports " + assetQAddr7 + ":23 none", "ports " + assetQAddr9 + ":3389 none"})
	if got := ackActions(r); !slices.Equal(got, want) {
		t.Errorf("unack did\n %q\nwant\n %q", got, want)
	}
	f = notes.Parse([]byte(h.ReadOut(assetQEng, notes.FileName)))
	if e, _ := f.Lookup(email); e.Text != "The client knows." {
		t.Errorf("unack left the email note as %q", e.Text)
	}
	if len(f.Entries) != 1 {
		t.Errorf("unack left %d notes, want 1", len(f.Entries))
	}
	if env := assetQJSON(t, h, "findings", "-e", assetQEng); env.Data["acknowledged_hidden"] != json.Number("0") {
		t.Errorf("after unack, findings hides %v", env.Data["acknowledged_hidden"])
	}
}

// ack refuses to run without a choice of findings, with both a value and filters, and with a
// status it doesn't know, and writes nothing.
func TestNotesAck_RefusesBadInput(t *testing.T) {
	t.Parallel()
	h := newAssetQWorld(t)
	for _, args := range [][]string{
		{},
		{"--exclude-category", "email"},
		{"ports " + assetQAddr6 + ":3389", "--category", "ports"},
		{"--category", "ports", "--status", "done"},
		{"nonsense " + assetQAddr6},
	} {
		full := append([]string{"recon", "notes", "ack", "--output-dir", h.OutputDir, "-e", assetQEng}, args...)
		if code := h.Run(full...); code != 2 {
			t.Errorf("ack %q: exit %d, want 2\nstderr %s", args, code, h.Stderr.String())
		}
	}
	if got := h.ReadOut(assetQEng, notes.FileName); got != "" {
		t.Errorf("a refused ack wrote notes.md:\n%s", got)
	}
}
