package cli_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// helpParagraphs runs a help screen with the default procedures and returns its text with each
// run of white space as one space, and its paragraphs the same way.
func helpParagraphs(t *testing.T, args ...string) (text string, paragraphs []string) {
	t.Helper()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Run(args...); code != 0 {
		t.Fatalf("%v: exit %d, stderr %q", args, code, h.Stderr.String())
	}
	out := h.Stdout.String()
	for p := range strings.SplitSeq(out, "\n\n") {
		paragraphs = append(paragraphs, strings.Join(strings.Fields(p), " "))
	}
	return strings.Join(strings.Fields(out), " "), paragraphs
}

// between is the part of text after the first heading and before the next one.
func between(t *testing.T, text, heading, next string) string {
	t.Helper()
	_, rest, ok := strings.Cut(text, heading)
	if !ok {
		t.Fatalf("help has no %q section", heading)
	}
	section, _, ok := strings.Cut(rest, next)
	if !ok {
		t.Fatalf("help has no %q section after %q", next, heading)
	}
	return section
}

// The passive-boundary topic names the CORS check among what --passive skips and what a target
// can receive, quotes the two Origin values it sends as the one exception to requests carrying
// nothing made up, lists the Firebase check under third parties, and lists Origin among the
// names a request-ID header cannot take.
func TestHelpPassiveBoundary_DescribesTheCORSAndFirebaseChecks(t *testing.T) {
	t.Parallel()
	text, paragraphs := helpParagraphs(t, "help", "passive-boundary")
	paragraph := func(anchor string) string {
		for _, p := range paragraphs {
			if strings.Contains(p, anchor) {
				return p
			}
		}
		t.Fatalf("no paragraph contains %q", anchor)
		return ""
	}
	if p := paragraph("--passive applies to this run"); !strings.Contains(p, "cors") {
		t.Errorf("the list of what --passive skips lacks cors: %q", p)
	}
	target := between(t, text, "What a target can receive", "Which addresses nyx contacts")
	if !strings.Contains(target, "CORS") {
		t.Errorf("what a target can receive lacks the CORS check: %q", target)
	}
	exception := ""
	for _, p := range paragraphs {
		if strings.Contains(p, "credentials") && strings.Contains(p, "form submissions") && strings.Contains(p, "injected payloads") {
			exception = p
		}
	}
	if exception == "" {
		t.Fatal("no paragraph says target requests carry no credentials, form submissions or injected payloads")
	}
	for _, want := range []string{"Origin", "https://origin-check.example", "null"} {
		if !strings.Contains(exception, want) {
			t.Errorf("the paragraph on what target requests carry lacks %q: %q", want, exception)
		}
	}
	third := between(t, text, "What third parties receive", "Source limits and failures")
	if !strings.Contains(third, "Firebase") {
		t.Errorf("what third parties receive lacks the Firebase check: %q", third)
	}
	if strings.Contains(target, "Firebase") {
		t.Errorf("the Firebase check is listed as target contact: %q", target)
	}
	if p := paragraph("nyx validates the header name"); !strings.Contains(p, "Origin") {
		t.Errorf("the rejected request-ID header names lack Origin: %q", p)
	}
}

// The findings topic lists the three new types with their severities.
func TestHelpFindings_ListsTheNewTypes(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Run("help", "findings"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	for _, want := range [][]string{
		{"web-posture", "debug-page", "medium"},
		{"web-posture", "cors-credentials", "medium"},
		{"exposure", "firebase-readable", "high"},
	} {
		found := false
		for line := range strings.Lines(h.Stdout.String()) {
			if f := strings.Fields(line); len(f) > 3 && f[0] == want[0] && f[1] == want[1] {
				found = true
				if f[2] != want[2] {
					t.Errorf("%s %s is %s, want %s", want[0], want[1], f[2], want[2])
				}
			}
		}
		if !found {
			t.Errorf("help findings has no row for %s %s", want[0], want[1])
		}
	}
}

// The files topic names each new type under the risk file that holds it.
func TestHelpFiles_NamesTheNewTypesUnderTheirFiles(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Run("help", "files"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	sections := map[string]string{} // file -> its section, up to the next blank line
	for s := range strings.SplitSeq(h.Stdout.String(), "\n\n") {
		name, _, _ := strings.Cut(s, ":")
		sections[strings.TrimSpace(name)] = strings.Join(strings.Fields(s), " ")
	}
	for file, types := range map[string][]string{
		"risk-web-posture.csv": {"debug-page", "cors-credentials"},
		"risk-exposure.csv":    {"firebase-readable"},
	} {
		for _, typ := range types {
			if !strings.Contains(sections[file], typ) {
				t.Errorf("%s does not name %s: %q", file, typ, sections[file])
			}
		}
	}
	if strings.Contains(sections["risk-web-posture.csv"], "firebase-readable") || strings.Contains(sections["risk-exposure.csv"], "cors-credentials") {
		t.Error("a new type is named under the wrong file")
	}
}

// The procedures topic lists the CORS check as target contact and the Firebase check as
// third-party contact.
func TestHelpProcedures_ListsTheNewChecksWithTheirContact(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, clitest.DefaultProcedureList()...)
	if code := h.Run("help", "procedures"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.Stderr.String())
	}
	for name, contact := range map[string]string{"cors": "target", "firebase": "third party"} {
		found := false
		for line := range strings.Lines(h.Stdout.String()) {
			f := strings.Fields(line)
			if len(f) < 2 || strings.TrimRight(f[0], "*") != name {
				continue
			}
			found = true
			if got := strings.Join(f[1:1+len(strings.Fields(contact))], " "); got != contact {
				t.Errorf("%s contact is %q, want %q: %q", name, got, contact, line)
			}
		}
		if !found {
			t.Errorf("help procedures does not list %s", name)
		}
	}
}
