package viewer

import (
	"slices"
	"testing"

	"github.com/rafaelh/nyx/internal/viewer/results"
)

// Folds are kept by file name and group value, so they hold when the sections change order, as
// they would when the files are read again.
func TestTabView_FoldsFollowTheFileAndTheGroupNotTheIndex(t *testing.T) {
	t.Parallel()
	email, ports := grpEmail(), grpPorts()
	tv := newTabView(results.Tab{Name: "Findings", Sections: []results.Section{email, ports}}, true, narrowing{})
	tv.rebuild(80)
	// Fold risk-email.csv, then the high group of risk-ports.csv.
	fold := func(i int) {
		t.Helper()
		tv.selectAt(i, 30)
		if !tv.enter() {
			t.Fatalf("enter on selectable line %d changed nothing", i)
		}
		tv.flatten()
	}
	fold(0)
	fold(foldKeyLine(t, tv, 1, "high"))

	old := tv
	tv = newTabView(results.Tab{Name: "Findings", Sections: []results.Section{ports, email}}, true, narrowing{})
	tv.carry(old, 80)
	tv.rebuild(80)

	var got []string
	for _, r := range tv.lines {
		switch r.kind {
		case kindHeading:
			got = append(got, tv.sections[r.section].File+screenFolded(tv.folded[tv.sections[r.section].File]))
		case kindGroup:
			k := tv.keyOf(int(r.section), int(r.group))
			name := k.value
			if k.kind == results.GroupOld {
				name = "(no longer current)"
			}
			got = append(got, name+screenFolded(tv.groupFolded[k]))
		case kindHeader, kindRow, kindText, kindDetail, kindProblem, kindBlank, kindEmpty:
		}
	}
	want := []string{"risk-ports.csv", "high folded", "low", "(no longer current)", "risk-email.csv folded"}
	if !slices.Equal(got, want) {
		t.Errorf("after the sections changed order the headings are %q, want %q", got, want)
	}
}

// Two files whose names sanitise alike fold apart.
func TestTabView_FilesNamedAlikeFoldApart(t *testing.T) {
	t.Parallel()
	a := results.NewCSV("a?.csv", dated("value", "reason"), current("192.0.2.1", "one"))
	b := results.NewCSV("a?.csv", dated("value", "reason"), current("192.0.2.2", "two"))
	tv := newTabView(results.Tab{Name: "Other", Sections: []results.Section{a, b}}, true, narrowing{})
	tv.rebuild(80)
	tv.selectAt(0, 30)
	if !tv.enter() {
		t.Fatal("enter on the first heading changed nothing")
	}
	tv.flatten()
	var folded []bool
	for _, r := range tv.lines {
		if r.kind == kindHeading {
			folded = append(folded, tv.isFolded(r))
		}
	}
	if !slices.Equal(folded, []bool{true, false}) {
		t.Errorf("after folding the first of two files named alike the headings are folded %v, want [true false]", folded)
	}
}

// foldKeyLine is the place in sel of the heading of section si's group whose value is value.
func foldKeyLine(t *testing.T, tv *tabView, si int, value string) int {
	t.Helper()
	for i, li := range tv.sel {
		r := tv.lines[li]
		if r.kind == kindGroup && int(r.section) == si && tv.sections[si].Groups[r.group].Value.Text == value {
			return i
		}
	}
	t.Fatalf("section %d has no %q group heading", si, value)
	return -1
}

func screenFolded(folded bool) string {
	if folded {
		return " folded"
	}
	return ""
}
