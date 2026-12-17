package cli_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/recon/output"
	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/testkit"
)

// fileMap is nyx help files --json's data.
type fileMap struct {
	Files []mapFile  `json:"files"`
	Joins []fileJoin `json:"joins"`
}

// mapFile is one file of the file map.
type mapFile struct {
	Name    string `json:"name"`
	Format  string `json:"format"`
	Doc     string `json:"doc"`
	Columns []struct {
		Name      string  `json:"name"`
		Doc       string  `json:"doc"`
		Separator *string `json:"separator"`
	} `json:"columns"`
}

// fileJoin is one join group of the file map.
type fileJoin struct {
	Key     string `json:"key"`
	Members []struct {
		File    string   `json:"file"`
		Columns []string `json:"columns"`
		How     string   `json:"how"`
	} `json:"members"`
}

// readFileMap runs nyx help files --json and returns its data, with the keys of every object
// checked.
func readFileMap(t *testing.T, h *clitest.Harness) fileMap {
	t.Helper()
	data := topicData(t, h, "help", "files", "--json")
	keys := func(what string, raw json.RawMessage, want ...string) {
		t.Helper()
		if got := clitest.Sorted(clitest.KeysOf(t, raw)); !slices.Equal(got, clitest.Sorted(want)) {
			t.Errorf("%s keys = %v, want %v", what, got, clitest.Sorted(want))
		}
	}
	keys("data", data, "files", "joins", "run_file")
	var raw struct {
		Files []struct {
			Columns []json.RawMessage `json:"columns"`
		} `json:"files"`
		Joins []struct {
			Members []json.RawMessage `json:"members"`
		} `json:"joins"`
	}
	var objects struct {
		Files []json.RawMessage `json:"files"`
		Joins []json.RawMessage `json:"joins"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("data: %v\n%s", err, data)
	}
	if err := json.Unmarshal(data, &objects); err != nil {
		t.Fatalf("data: %v\n%s", err, data)
	}
	for i, f := range objects.Files {
		keys("file", f, "name", "format", "doc", "columns")
		for _, c := range raw.Files[i].Columns {
			keys("column", c, "name", "doc", "separator")
		}
	}
	for i, j := range objects.Joins {
		keys("join", j, "key", "members")
		for _, m := range raw.Joins[i].Members {
			keys("join member", m, "file", "columns", "how")
		}
	}
	var m fileMap
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("data: %v\n%s", err, data)
	}
	return m
}

// nyx help files --json lists every file a run writes, in order, each with its format and its
// description, and each CSV's columns in order with their descriptions, as the schema gives them,
// and the separator of every list column. Its join groups are the schema's.
func TestFilesTopic_JSONListsEveryFile(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = topicVersion
	m := readFileMap(t, h)

	var want, got []string
	for _, f := range output.Default() {
		want = append(want, f.Name)
	}
	for _, f := range m.Files {
		got = append(got, f.Name)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("files = %v, want every file a run writes, in order: %v", got, want)
	}
	for _, f := range m.Files {
		checkMapFile(t, f)
	}
	checkMapJoins(t, m.Joins)
}

// checkMapFile checks one file of the file map against the schema.
func checkMapFile(t *testing.T, f mapFile) {
	t.Helper()
	sf := schema.MustLookup(f.Name)
	if wantFormat := map[schema.Format]string{schema.CSV: "csv", schema.TXT: "txt"}[sf.Format]; f.Format != wantFormat {
		t.Errorf("%s: format %q, want %q", f.Name, f.Format, wantFormat)
	}
	if strings.TrimSpace(f.Doc) == "" || f.Doc != sf.Doc {
		t.Errorf("%s: doc %q, want the schema's %q", f.Name, f.Doc, sf.Doc)
	}
	var names []string
	for _, c := range f.Columns {
		if schema.IsRunColumn(c.Name) {
			continue // the run columns every CSV ends with may be described with each file
		}
		names = append(names, c.Name)
		sc, ok := sf.Column(c.Name)
		if !ok {
			continue
		}
		if strings.TrimSpace(c.Doc) == "" || c.Doc != sc.Doc {
			t.Errorf("%s %s: doc %q, want the schema's %q", f.Name, c.Name, c.Doc, sc.Doc)
		}
		switch sep := c.Separator; {
		case sc.Sep != "" && (sep == nil || *sep != sc.Sep):
			t.Errorf("%s %s is a list joined with %q, but its separator is %v", f.Name, c.Name, sc.Sep, show(sep))
		case sc.Sep == "" && sep != nil && *sep != "":
			t.Errorf("%s %s is not a list, but its separator is %q", f.Name, c.Name, *sep)
		}
	}
	if !slices.Equal(names, sf.Names()) {
		t.Errorf("%s: columns %v, want %v", f.Name, names, sf.Names())
	}
}

// checkMapJoins checks that the file map's join groups are the schema's, in order.
func checkMapJoins(t *testing.T, got []fileJoin) {
	t.Helper()
	joins := schema.Joins()
	if len(got) == 0 || len(got) != len(joins) {
		t.Fatalf("%d join groups, want the schema's %d", len(got), len(joins))
	}
	for i, j := range got {
		sj := joins[i]
		if j.Key != sj.Key || len(j.Members) != len(sj.Members) {
			t.Errorf("join %d: key %q with %d members, want %q with %d", i, j.Key, len(j.Members), sj.Key, len(sj.Members))
			continue
		}
		for k, mem := range j.Members {
			sm := sj.Members[k]
			if mem.File != sm.File || !slices.Equal(mem.Columns, sm.Columns) || mem.How != sm.How {
				t.Errorf("join %s member %d = %+v, want the schema's %+v", j.Key, k, mem, sm)
			}
		}
	}
}

// show is a separator for a message: its value, or null.
func show(sep *string) string {
	if sep == nil {
		return "null"
	}
	return `"` + *sep + `"`
}

// The joins pin the two keys a plain column comparison would miss: an open port joins the port
// finding as address:port with an IPv6 address in brackets, and a web service's URL joins a
// sensitive-path finding's URL with its path cut.
func TestFilesTopic_JoinsPinAddressPortAndURLWithoutPath(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = topicVersion
	m := readFileMap(t, h)
	member := func(j fileJoin, file string, columns ...string) (how string, ok bool) {
		for _, mem := range j.Members {
			if mem.File == file && slices.Equal(mem.Columns, columns) {
				return mem.How, true
			}
		}
		return "", false
	}
	group := func(key string) (fileJoin, bool) {
		i := slices.IndexFunc(m.Joins, func(j fileJoin) bool { return j.Key == key })
		if i < 0 {
			return fileJoin{}, false
		}
		return m.Joins[i], true
	}

	ports, ok := group("address:port")
	if !ok {
		t.Fatalf("no address:port join group in %+v", m.Joins)
	}
	for _, file := range []string{"open-ports.csv", "risk-ports.csv"} {
		how, ok := member(ports, file, "ip", "port")
		if !ok {
			t.Errorf("the address:port group lacks %s ip and port: %+v", file, ports.Members)
			continue
		}
		if !strings.Contains(how, "[") && !strings.Contains(strings.ToLower(how), "bracket") {
			t.Errorf("%s ip and port: how %q does not say an IPv6 address is in brackets", file, how)
		}
	}

	origin, ok := group("origin")
	if !ok {
		t.Fatalf("no origin join group in %+v", m.Joins)
	}
	if _, ok := member(origin, "web-services.csv", "url"); !ok {
		t.Errorf("the origin group lacks web-services.csv url: %+v", origin.Members)
	}
	how, ok := member(origin, "risk-sensitive-paths.csv", "url", "path")
	if !ok {
		t.Errorf("the origin group lacks risk-sensitive-paths.csv url less its path: %+v", origin.Members)
	} else if !strings.Contains(strings.ToLower(how), "path") {
		t.Errorf("risk-sensitive-paths.csv url and path: how %q does not say the path is cut", how)
	}
}

// nyx help files describes every file a run writes, and every column of a CSV on one line of its
// own with its description; it names each join group's key and its members as file.column. A
// list column's line shows its separator.
func TestFilesTopic_TextDescribesEveryColumnOnOneLine(t *testing.T) {
	t.Parallel()
	h := clitest.New(t, testkit.Noop())
	h.Version = topicVersion
	m := readFileMap(t, h)
	if code := h.Run("help", "files"); code != 0 || h.Stderr.Len() != 0 {
		t.Fatalf("help files: exit %d, stderr %q", code, h.Stderr.String())
	}
	text := h.Stdout.String()
	if strings.Contains(text, "\x1b") {
		t.Error("the file map to a pipe is coloured")
	}
	lines := textLines(text)
	for _, f := range output.Default() {
		sf := schema.MustLookup(f.Name)
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, f.Name) }) {
			t.Errorf("no line names %s", f.Name)
		}
		for _, c := range sf.Columns {
			i := slices.IndexFunc(lines, func(l string) bool {
				name, doc := strings.Index(l, c.Name), strings.Index(l, c.Doc)
				return c.Doc != "" && name >= 0 && doc > name
			})
			switch {
			case i < 0:
				t.Errorf("%s %s: no line names the column and then its description %q", f.Name, c.Name, c.Doc)
			case c.Sep != "" && !strings.Contains(strings.Replace(lines[i], c.Doc, "", 1), c.Sep):
				t.Errorf("%s %s: its line does not show the separator %q: %q", f.Name, c.Name, c.Sep, lines[i])
			}
		}
	}
	if len(m.Joins) == 0 {
		t.Fatal("the file map has no join groups")
	}
	for _, j := range m.Joins {
		if !strings.Contains(text, j.Key) {
			t.Errorf("the file map does not name the join key %q", j.Key)
		}
		for _, mem := range j.Members {
			if len(mem.Columns) > 0 && !strings.Contains(text, mem.File+"."+mem.Columns[0]) {
				t.Errorf("the file map does not name the join member %s.%s", mem.File, mem.Columns[0])
			}
		}
	}
	for _, args := range [][]string{{"files"}, {"files", "--help"}} {
		if code := h.Run(args...); code != 0 || h.Stdout.String() != text {
			t.Errorf("nyx %v (exit %d) is not what nyx help files prints", args, code)
		}
	}
}
