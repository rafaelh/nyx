package viewer

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen/screentest"
	"github.com/rafaelh/nyx/internal/viewer/results"
)

// + is in the key list's Other group, saying it starts a note.
func TestNotePicker_PlusIsInTheKeyList(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}))
	h.press("?")
	text := keyListText(h)
	plus := slices.IndexFunc(text, func(l string) bool {
		return regexp.MustCompile(`^\+\s`).MatchString(l) && strings.Contains(strings.ToLower(l), "note")
	})
	other, mouse := slices.Index(text, "Other"), slices.Index(text, "Mouse")
	if plus < 0 {
		t.Fatalf("the key list has no + line that names a note:\n%s", strings.Join(text, "\n"))
	}
	if plus <= other || plus >= mouse {
		t.Errorf("+ is at key list line %d, want it under Other (%d–%d):\n%s", plus, other, mouse, strings.Join(text, "\n"))
	}
}

// nbWebServices is web-services.csv with one service, grouped by its host.
func nbWebServices(t *testing.T) results.Results {
	t.Helper()
	return build(tabs{"Web": {nbSchemaCSV(t, "web-services.csv",
		map[string]string{"url": "https://app.example.com", "host": "app.example.com", "port": "443", "scheme": "https", "status": "200"})}})
}

// The + Note hint goes on footer line 2 after the other hints when there is room for it, and is
// the one cut when there isn't.
func TestNotePicker_TheFooterHintShowsWhenThereIsRoom(t *testing.T) {
	t.Parallel()
	h := open(t, build(tabs{"Scope": {scopeRows(3)}}))
	nbSelect(t, h, hostN(1))
	if _, l2 := h.footer(); !strings.HasSuffix(strings.TrimRight(l2, " "), "y Copy  + Note") {
		t.Errorf("footer line 2 on a row = %q, want the other hints and then + Note", l2)
	}

	// A group heading's hints fill 80 columns, and leave no room for it.
	for _, w := range []int{80, 120} {
		h := open(t, nbWebServices(t), atSize(w, 16))
		h.toTab("Web")
		nbSelect(t, h, "app.example.com")
		_, l2 := h.footer()
		if !strings.Contains(l2, "g Fold groups") || !strings.Contains(l2, "y Copy") {
			t.Errorf("at %d columns footer line 2 on a group heading = %q, want its fold hints whole", w, l2)
		}
		if lw := layout.Measure(l2); lw > w {
			t.Errorf("at %d columns footer line 2 is %d cells: %q", w, lw, l2)
		}
		if has := strings.Contains(l2, "+ Note"); has != (w > 80) {
			t.Errorf("at %d columns footer line 2 on a group heading = %q; want + Note only when it fits", w, l2)
		}
	}
}

// nbPicker opens res at w×ht on tab, selects the first line holding sub and presses +, which must
// list first.
func nbPicker(t *testing.T, res results.Results, tab, sub, first string, w, ht int, opts ...vtOpt) *vt {
	t.Helper()
	h := open(t, res, append([]vtOpt{atSize(w, ht)}, opts...)...)
	h.toTab(tab)
	nbSelect(t, h, sub)
	h.press("+")
	if !strings.Contains(h.bodyText(), first) {
		t.Fatalf("+ on the line holding %q lists no %q:\n%s", sub, first, h.bodyText())
	}
	return h
}

// nbPickerLine is the body line that holds label, without the pointer, failing the test when
// none does.
func nbPickerLine(t *testing.T, h *vt, label string) string {
	t.Helper()
	i := h.find(label)
	if i < 0 {
		t.Fatalf("the list has no %q:\n%s", label, h.bodyText())
	}
	return strings.Replace(h.body()[i], ">", " ", 1)
}

// With several values, + lists each with its kind.
func TestNotePicker_ListsTheValuesWithTheirKinds(t *testing.T) {
	t.Parallel()
	ports := nbSchemaCSV(t, "open-ports.csv",
		map[string]string{"ip": "192.0.2.10", "port": "443", "hostnames": "www.example.com", "source": "shodan", "technologies": "Apache:2.4.57"},
		map[string]string{"ip": "2001:db8::1", "port": "8443", "source": "nyx"})
	email := nbSchemaCSV(t, "risk-email.csv", map[string]string{"severity": "medium", "root": "example.com", "type": "dmarc-none", "detail": "DMARC policy is none"})
	for _, c := range []struct {
		res       results.Results
		tab, sub  string
		labels    []string
		techWords []string // words the technology's line holds, when there is one
	}{
		{build(tabs{"Services": {ports}}), "Services", "443",
			[]string{"IP 192.0.2.10", "IP:port 192.0.2.10:443", "hostname www.example.com"}, []string{"technology", "Apache", "2.4.57"}},
		{build(tabs{"Services": {ports}}), "Services", "8443",
			[]string{"IP 2001:db8::1", "IP:port [2001:db8::1]:8443"}, nil},
		{nbWebServices(t), "Web", "https://app.example.com",
			[]string{"URL https://app.example.com", "hostname app.example.com"}, nil},
		{build(tabs{"Findings": {email}}), "Findings", "dmarc-none",
			[]string{"hostname example.com", "finding email example.com"}, nil},
	} {
		t.Run(c.sub, func(t *testing.T) {
			t.Parallel()
			h := nbPicker(t, c.res, c.tab, c.sub, c.labels[0], 120, 30)
			screentest.MustHave(t, h.bodyText(), c.labels...)
			if c.techWords != nil {
				l := nbPickerLine(t, h, "Apache")
				screentest.MustHave(t, l, c.techWords...)
			}
		})
	}
}

// nbManyHosts is ips.csv with one address and n hostnames, h1.example.com up.
func nbManyHosts(t *testing.T, n int) results.Results {
	t.Helper()
	hosts := make([]string, n)
	for i := range n {
		hosts[i] = hostN(i + 1)
	}
	return build(tabs{"Hosts": {nbSchemaCSV(t, "ips.csv", map[string]string{"ip": "192.0.2.10", "hostnames": strings.Join(hosts, ";")})}})
}

// A list longer than the body scrolls to the selected value, and enter starts a note on it.
func TestNotePicker_ALongListScrolls(t *testing.T) {
	t.Parallel()
	h := nbPicker(t, nbManyHosts(t, 30), "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16)
	last := "hostname " + hostN(30)
	screentest.MustNotHave(t, h.bodyText(), last)
	h.press("end")
	screentest.MustHave(t, h.bodyText(), last)
	screentest.MustNotHave(t, h.bodyText(), "IP 192.0.2.10")
	h.press("enter")
	if nbSideLine(h, last) == "" {
		t.Errorf("enter on %q did not start a note on it:\n%s", last, nbFrame(h))
	}
}

// A value that already has a note is marked in the list, and one without isn't.
func TestNotePicker_MarksValuesThatHaveANote(t *testing.T) {
	t.Parallel()
	ips := nbSchemaCSV(t, "ips.csv", map[string]string{"ip": "192.0.2.10", "hostnames": "www.example.com;mail.example.com"})
	plain := build(tabs{"Hosts": {ips}})
	noted := nbWith(build(tabs{"Hosts": {ips}}), nbEntry(nbHost("mail.example.com"), "the mail relay", nbChanged))
	without := nbPicker(t, plain, "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16)
	with := nbPicker(t, noted, "Hosts", "192.0.2.10", "IP 192.0.2.10", 80, 16)
	if a, b := nbPickerLine(t, without, "hostname mail.example.com"), nbPickerLine(t, with, "hostname mail.example.com"); a == b {
		t.Errorf("mail.example.com has a note, and its line is %q as without one", b)
	}
	if a, b := nbPickerLine(t, without, "hostname www.example.com"), nbPickerLine(t, with, "hostname www.example.com"); a != b {
		t.Errorf("www.example.com has no note, and its line is %q, not %q as without notes", b, a)
	}
}

// A technology with no version says in the list that its note applies only where no version is
// known; one with a version doesn't.
func TestNotePicker_ATechnologyWithNoVersionSaysSo(t *testing.T) {
	t.Parallel()
	techs := nbSchemaCSV(t, "technologies.csv",
		map[string]string{"technology": "React", "categories": "JavaScript frameworks", "host": "app.example.com", "port": "443",
			"url": "https://app.example.com", "found_by": "httpprobe"},
		map[string]string{"technology": "nginx", "version": "1.18.0", "categories": "Web servers", "host": "app.example.com",
			"port": "443", "url": "https://app.example.com", "found_by": "httpprobe"})
	for _, c := range []struct {
		heading string
		none    bool
	}{{"React", true}, {"nginx", false}} {
		h := open(t, build(tabs{"Web": {techs}}), atSize(200, 30))
		h.toTab("Web")
		nbSelect(t, h, c.heading)
		h.press("down", "+")
		l := nbPickerLine(t, h, "technology "+c.heading)
		if got := strings.Contains(strings.ToLower(l), "no version"); got != c.none {
			t.Errorf("the %s row's technology is listed as %q; want it to say no version is known: %t", c.heading, l, c.none)
		}
	}
}

// esc closes the list and leaves the results as they were, starting no note.
func TestNotePicker_EscCancels(t *testing.T) {
	t.Parallel()
	h := open(t, nbManyHosts(t, 2))
	h.toTab("Hosts")
	nbSelect(t, h, "192.0.2.10")
	before := h.bodyText()
	h.press("+")
	if !strings.Contains(h.bodyText(), "IP 192.0.2.10") {
		t.Fatalf("+ on the ips.csv row lists no IP 192.0.2.10:\n%s", h.bodyText())
	}
	if quits(h.press("esc")) {
		t.Fatal("esc in the list quit")
	}
	if got := h.bodyText(); got != before {
		t.Errorf("after esc the body is\n%s\nwant it as before +\n%s", got, before)
	}
}

// With one value, + starts its note at once, beside the results.
func TestNotePicker_OneValueSkipsTheList(t *testing.T) {
	t.Parallel()
	h := open(t, nbHosts([]string{"www.example.com", "mail.example.com"}))
	h.toTab("Hosts")
	nbSelect(t, h, "mail.example.com")
	h.press("+")
	if nbSideLine(h, "hostname mail.example.com") == "" {
		t.Fatalf("+ on a TXT line did not start a note on its hostname:\n%s", nbFrame(h))
	}
	screentest.MustHave(t, strings.Join(nbLeft(h), "\n"), "subdomains.txt", "www.example.com")
}

// Where there is nothing to note, + says why in the notice row, and leaves the body as it was.
func TestNotePicker_NothingToNoteSaysWhy(t *testing.T) {
	t.Parallel()
	takeover := nbSchemaCSV(t, "risk-takeover.csv", map[string]string{"severity": "high", "target": "old.example.com",
		"type": "dns-nxdomain", "service": "Heroku", "detail": "old.example.com is an alias of a name that does not exist"})
	changes := nbSchemaCSV(t, "changes.csv", map[string]string{"change": "new", "kind": "hostname", "key": "new.example.com", "scope": "in-scope"})
	extra := results.NewCSV("extra.csv", []string{"host", "url"}, []string{"www.example.com", "https://www.example.com"})
	for _, c := range []struct {
		what     string
		res      results.Results
		tab, sub string
	}{
		{"a file heading", nbHosts([]string{"www.example.com"}), "Hosts", "subdomains.txt"},
		{"a severity group", build(tabs{"Findings": {takeover}}), "Findings", "high"},
		{"a change group", build(tabs{"Changes": {changes}}), "Changes", "new"},
		{"an Other-tab row", build(tabs{"Other": {extra}}), "Other", "www.example.com"},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			h := open(t, c.res, atSize(120, 30))
			h.toTab(c.tab)
			nbSelect(t, h, c.sub)
			body, notice := h.bodyText(), h.notice()
			h.press("+")
			if got := h.bodyText(); got != body {
				t.Errorf("+ on %s changed the body:\n%s\nwas\n%s", c.what, got, body)
			}
			if got := strings.TrimSpace(h.notice()); got == "" || got == strings.TrimSpace(notice) {
				t.Errorf("+ on %s left the notice row %q, want it to say why there is nothing to note", c.what, got)
			}
		})
	}
}
