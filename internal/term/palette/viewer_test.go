package palette_test

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/term/palette"
)

// viewerRoles are the Viewer group's roles in document order, with their 16-colour SGR codes.
// heading, header and severity-high are drawn bold by the viewer, which applies the bold itself.
var viewerRoles = []struct {
	name string
	sgr  string
}{
	{"heading", "96"},
	{"header", "37"},
	{"severity-high", "91"},
	{"severity-medium", "33"},
	{"severity-low", "36"},
	{"confidence-high", "92"},
	{"confidence-medium", "95"},
	{"confidence-low", "37"},
	{"host", "94"},
	{"host-sep", "97"},
	{"address", "35"},
	{"address-sep", "95"},
	{"url", "96"},
	{"url-sep", "97"},
	{"status-2xx", "32"},
	{"status-3xx", "34"},
	{"status-4xx", "33"},
	{"status-5xx", "91"},
	{"yes", "32"},
	{"no", "31"},
	{"date", "37"},
	{"date-sep", "97"},
	{"number", "93"},
	{"number-sep", "97"},
	{"code-keyword", "35"},
	{"code-string", "33"},
	{"code-number", "95"},
	{"code-name", "32"},
	{"code-comment", "90"},
	{"code-match", "94"},
	{"technology", "92"},
	{"technology-version", "36"},
	{"technology-category", "32"},
	{"md-heading", "95"},
	{"md-strong", "33"},
	{"md-emph", "93"},
	{"md-deleted", "91"},
	{"md-code", "32"},
	{"md-marker", "36"},
	{"md-link", "96"},
	{"md-url", "35"},
	{"faint", "90"},
}

func TestViewer_GroupListsEveryRoleInOrder(t *testing.T) {
	t.Parallel()
	var want []string
	for _, r := range viewerRoles {
		want = append(want, r.name)
	}
	if got := palette.Names(palette.Viewer); !slices.Equal(got, want) {
		t.Errorf("viewer roles = %q\nwant %q", got, want)
	}
	if !slices.Contains(palette.Groups(), palette.Viewer) {
		t.Errorf("groups %q leave out the viewer group", palette.Groups())
	}
}

func TestViewer_SixteenColourCodes(t *testing.T) {
	t.Parallel()
	for _, r := range viewerRoles {
		if got, want := palette.Color16.Text(palette.Viewer, r.name, "x"), "\x1b["+r.sgr+"mx\x1b[0m"; got != want {
			t.Errorf("%s at 16 colours = %q, want %q", r.name, got, want)
		}
	}
	for _, bold := range []struct{ name, sgr string }{{"heading", "1;96"}, {"header", "1;37"}, {"severity-high", "1;91"}} {
		if got, want := palette.Color16.BoldText(palette.Viewer, bold.name, "x"), "\x1b["+bold.sgr+"mx\x1b[0m"; got != want {
			t.Errorf("bold %s at 16 colours = %q, want %q", bold.name, got, want)
		}
	}
}

// Every role has a foreground of its own at 256 colours and at 24 bits, and no background.
func TestViewer_EveryRoleHasA256ColourAndATrueColourForeground(t *testing.T) {
	t.Parallel()
	c256 := regexp.MustCompile(`^\x1b\[38;5;(\d+)mx\x1b\[0m$`)
	c24 := regexp.MustCompile(`^\x1b\[38;2;\d+;\d+;\d+mx\x1b\[0m$`)
	for _, r := range viewerRoles {
		got := palette.Color256.Text(palette.Viewer, r.name, "x")
		if m := c256.FindStringSubmatch(got); m == nil {
			t.Errorf("%s at 256 colours = %q, want a 38;5;n foreground", r.name, got)
		} else if n, _ := strconv.Atoi(m[1]); n < 16 || n > 255 {
			t.Errorf("%s at 256 colours uses colour %d, want a fixed one from 16 to 255", r.name, n)
		}
		if got := palette.TrueColor.Text(palette.Viewer, r.name, "x"); !c24.MatchString(got) {
			t.Errorf("%s at 24 bits = %q, want a 38;2;r;g;b foreground", r.name, got)
		}
		if got := palette.None.Text(palette.Viewer, r.name, "x"); got != "x" {
			t.Errorf("%s without colour = %q, want the text alone", r.name, got)
		}
	}
}

// Severity takes Dracula's red, orange and cyan.
func TestViewer_SeverityIsDraculaRedOrangeAndCyan(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"severity-high":   "\x1b[38;2;255;85;85mx\x1b[0m",   // #FF5555
		"severity-medium": "\x1b[38;2;255;184;108mx\x1b[0m", // #FFB86C
		"severity-low":    "\x1b[38;2;139;233;253mx\x1b[0m", // #8BE9FD
	} {
		if got := palette.TrueColor.Text(palette.Viewer, name, "x"); got != want {
			t.Errorf("%s at 24 bits = %q, want %q", name, got, want)
		}
	}
}

// A note's Markdown takes Dracula's Markdown colours.
func TestViewer_MarkdownIsDracula(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"md-heading": "\x1b[38;2;189;147;249mx\x1b[0m", // purple #BD93F9
		"md-strong":  "\x1b[38;2;255;184;108mx\x1b[0m", // orange #FFB86C
		"md-emph":    "\x1b[38;2;241;250;140mx\x1b[0m", // yellow #F1FA8C
		"md-deleted": "\x1b[38;2;255;85;85mx\x1b[0m",   // red #FF5555
		"md-code":    "\x1b[38;2;80;250;123mx\x1b[0m",  // green #50FA7B
		"md-marker":  "\x1b[38;2;139;233;253mx\x1b[0m", // cyan #8BE9FD
		"md-link":    "\x1b[38;2;139;233;253mx\x1b[0m", // cyan #8BE9FD
		"md-url":     "\x1b[38;2;255;121;198mx\x1b[0m", // pink #FF79C6
	} {
		if got := palette.TrueColor.Text(palette.Viewer, name, "x"); got != want {
			t.Errorf("%s at 24 bits = %q, want %q", name, got, want)
		}
	}
}

// A separator is a lighter tint of its role's colour, halfway to white.
func TestViewer_SeparatorShades(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"address-sep": "\x1b[38;2;255;188;227mx\x1b[0m", // #FFBCE3, from address #FF79C6
		"host-sep":    "\x1b[38;2;193;213;255mx\x1b[0m", // #C1D5FF, from host #82AAFF
		"url-sep":     "\x1b[38;2;192;239;250mx\x1b[0m", // #C0EFFA, from url #80DEF5
		"date-sep":    "\x1b[38;2;212;216;227mx\x1b[0m", // #D4D8E3, from date #A9B1C6
		"number-sep":  "\x1b[38;2;255;229;192mx\x1b[0m", // #FFE5C0, from number #FFCA80
	} {
		if got := palette.TrueColor.Text(palette.Viewer, name, "x"); got != want {
			t.Errorf("%s at 24 bits = %q, want %q", name, got, want)
		}
	}
}

// At 16 colours the three severities differ from each other, high alone is bold, and no
// confidence level shares a code with a severity.
func TestViewer_SeveritiesAndConfidencesStayApartAtSixteenColours(t *testing.T) {
	t.Parallel()
	sgr := func(s string) string {
		s = strings.TrimPrefix(s, "\x1b[")
		p, _, _ := strings.Cut(s, "m")
		return p
	}
	sev := map[string]string{
		"high":   sgr(palette.Color16.BoldText(palette.Viewer, "severity-high", "x")),
		"medium": sgr(palette.Color16.Text(palette.Viewer, "severity-medium", "x")),
		"low":    sgr(palette.Color16.Text(palette.Viewer, "severity-low", "x")),
	}
	if sev["high"] == sev["medium"] || sev["high"] == sev["low"] || sev["medium"] == sev["low"] {
		t.Errorf("severities share a code: %v", sev)
	}
	if !strings.HasPrefix(sev["high"], "1;") {
		t.Errorf("high is %q, want bold", sev["high"])
	}
	codes := map[string]bool{}
	for _, p := range sev {
		for c := range strings.SplitSeq(p, ";") {
			if c != "1" {
				codes[c] = true
			}
		}
	}
	if len(codes) != 3 {
		t.Errorf("severity colour codes %v, want three", codes)
	}
	conf := map[string]bool{}
	for _, level := range []string{"confidence-high", "confidence-medium", "confidence-low"} {
		c := sgr(palette.Color16.Text(palette.Viewer, level, "x"))
		if c == "x" || codes[c] {
			t.Errorf("%s at 16 colours is %q, which is a severity colour or none", level, c)
		}
		conf[c] = true
	}
	if len(conf) != 3 {
		t.Errorf("confidence levels share a colour at 16 colours: %v", conf)
	}
}
