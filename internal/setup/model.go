package setup

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/term/sanitize"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// The smallest terminal the UI draws in.
const (
	minWidth  = 60
	minHeight = 16
)

// defaultTestTimeout is how long a key test may take.
const defaultTestTimeout = 15 * time.Second

// minTyped is the fewest runes of a partly typed or abandoned entry that are masked as a key.
// Shorter text would mask common letters everywhere, as configedit's minRedacted avoids.
const minTyped = 4

type tabID int

// The tabs, in the order they are shown.
const (
	tabKeys tabID = iota
	tabSettings
	tabSkip
	tabThreat
	tabCount
)

type mode int

// What the keyboard is doing.
const (
	modeBrowse mode = iota
	modeEdit
	modeQuit
	modeConflict
)

// keyRow is one key source on the Keys tab.
type keyRow struct {
	src         Source
	orig, cur   config.Secret
	origProblem string
	problem     string
	// gen rejects stale asynchronous test results after a key changes.
	gen    int
	cancel context.CancelFunc // set while a test runs
	result *TestResult
	record *KeyRecord // the file's record of orig
	// gh is the gh sign-in's state on a row whose key it fills. It is kept apart from the key,
	// its test result and its record, so changed, edits and the saved records never see it.
	gh ghInfo
}

// ghInfo is what setup knows of gh's sign-in for one key row. It holds no token.
type ghInfo struct {
	cancel context.CancelFunc // set while a check runs
	state  *GHState           // the last answer
	token  *TestResult        // the result of the last test of gh's token
}

// running reports whether a check of gh's sign-in is running.
func (g ghInfo) running() bool { return g.cancel != nil }

// usesGH reports whether the row shows the gh sign-in: its source is filled by it and the value on
// screen is blank.
func (r *keyRow) usesGH() bool { return r.src.GHSignIn && r.cur.Blank() }

// ghSkipped reports whether the row's procedure is in the saved skip list, so gh is not used.
func (m *model) ghSkipped(r *keyRow) bool { return slices.Contains(m.skip.origOn, r.src.Name) }

// changed detects unsaved key edits, problem fixes and test results missing from the file.
func (r *keyRow) changed() bool { return r.keyChanged() || r.tested() }

// keyChanged includes newly entered keys and edits resolving key problems.
func (r *keyRow) keyChanged() bool {
	return r.cur != r.orig || (r.origProblem != "" && r.problem == "")
}

// tested accepts only this session's result matching the current key.
func (r *keyRow) tested() bool { return r.result != nil && r.result.Status != TestUnknown }

// recordShownFor limits how long saved test results appear current to the user.
const recordShownFor = 90 * 24 * time.Hour

// now is the clock's time.
func (m *model) now() time.Time {
	if m.o.Now != nil {
		return m.o.Now()
	}
	return time.Now()
}

// today uses the clock's local calendar date for key records.
func (m *model) today() time.Time {
	y, mo, d := m.now().Date()
	return time.Date(y, mo, d, 0, 0, 0, 0, time.UTC)
}

// fileRecord returns a visible, trustworthy saved test record. Edited keys, missing records and
// future-dated records return nil.
func (m *model) fileRecord(r *keyRow) (rec *KeyRecord, shown bool) {
	if r.record == nil || r.cur != r.orig {
		return nil, false
	}
	age := m.today().Sub(r.record.Day)
	if age < 0 {
		return nil, false
	}
	return r.record, age < recordShownFor
}

// newRecord chooses what to save: this session's test result, or an untested record for a key
// without one.
func (m *model) newRecord(r *keyRow) (KeyRecord, bool) {
	switch {
	case r.cur.Blank():
		return KeyRecord{}, false
	case r.tested() && r.result.Status == TestAccepted:
		return KeyRecord{Result: RecordAccepted, Day: m.today()}, true
	case r.tested():
		return KeyRecord{Result: RecordRejected, Day: m.today()}, true
	}
	if rec, _ := m.fileRecord(r); rec != nil {
		return KeyRecord{}, false
	}
	return KeyRecord{Result: RecordNotTested, Day: m.today()}, true
}

// testing reports whether a test of the key is running.
func (r *keyRow) testing() bool { return r.cancel != nil }

// threatEntry combines an active list with its latest update result from this session.
type threatEntry struct {
	list ThreatList
	// outcome/text describe the latest list update, with text cleared before/during
	// updates.
	outcome ThreatOutcome
	text    string
}

// settingRow is one setting on the Settings tab.
type settingRow struct {
	key     string
	orig    Value
	text    string
	set     bool
	problem string
}

func (r *settingRow) changed() bool {
	return r.set != r.orig.Set || r.text != r.orig.Text || (r.orig.Problem != "" && r.problem == "")
}

// relative describes the file's original path value. Editing the row removes that explanation
// because it no longer describes the entry.
func (r *settingRow) relative() string {
	if r.set == r.orig.Set && r.text == r.orig.Text {
		return r.orig.Relative
	}
	return ""
}

// listState is a list of procedures being edited on the Skip tab: skip or no_refresh.
type listState struct {
	key      string   // the setting's key
	on       []string // the valid procedures the list holds, in file order, then those toggled on
	problems []SkipProblem
	list     string // a problem with the list as a whole

	origOn       []string
	origProblems []SkipProblem
	origList     string
}

// newListState is the list of key as the snapshot holds it.
func newListState(key string, on []string, problems []SkipProblem, list string) listState {
	return listState{
		key: key, on: slices.Clone(on), problems: slices.Clone(problems), list: list,
		origOn: slices.Clone(on), origProblems: slices.Clone(problems), origList: list,
	}
}

func (s *listState) changed() bool {
	if len(s.on) != len(s.origOn) || len(s.problems) != len(s.origProblems) {
		return true
	}
	for _, name := range s.on {
		if !slices.Contains(s.origOn, name) {
			return true
		}
	}
	return s.origList != "" && s.list == ""
}

func (s *listState) toggle(name string) {
	if i := slices.Index(s.on, name); i >= 0 {
		s.on = slices.Delete(s.on, i, i+1)
	} else {
		s.on = append(s.on, name)
	}
	s.list = ""
}

// entries preserves file order, retains problem entries and appends newly enabled procedures.
func (s *listState) entries() []string {
	out := []string{}
	for _, name := range s.origOn {
		if slices.Contains(s.on, name) {
			out = append(out, name)
		}
	}
	for _, p := range s.problems {
		out = append(out, p.Entry)
	}
	for _, name := range s.on {
		if !slices.Contains(s.origOn, name) {
			out = append(out, name)
		}
	}
	return out
}

// noRefreshEntries are the entries no_refresh is saved with: none for an empty list, which would
// otherwise remove the setting and bring back its default, and no entry for the default itself.
func (s *listState) noRefreshEntries() []string {
	out := s.entries()
	switch {
	case len(out) == 0:
		return []string{"none"}
	case len(out) == len(config.DefaultNoRefresh) && !slices.ContainsFunc(out, func(n string) bool { return !slices.Contains(config.DefaultNoRefresh, n) }):
		return []string{}
	}
	return out
}

// skipExtra is a Skip tab row below the procedures: an entry of a list that is not valid, or a
// problem with a list as a whole (entry < 0).
type skipExtra struct {
	l     *listState
	entry int
}

// skipExtras are the rows below the procedures: skip's problems, then no_refresh's.
func (m *model) skipExtras() []skipExtra {
	var out []skipExtra
	for _, l := range []*listState{&m.skip, &m.noRefresh} {
		for i := range l.problems {
			out = append(out, skipExtra{l, i})
		}
		if l.list != "" {
			out = append(out, skipExtra{l, -1})
		}
	}
	return out
}

// editState is a field being edited.
type editState struct {
	tab tabID
	row int
	f   *screen.Field
}

// dialogState stores variable conflict-dialog content.
type dialogState struct {
	thenQuit bool     // the save that met the conflict was asked for by the quit dialog
	path     string   // the file the problems are about
	problems []string // what a reload found
}

// model holds editor state and config.Secret keys. Its formatting methods do not expose state.
type model struct {
	b       Backend
	o       Options
	banner  screen.Line // drawn on the rule row, such as news of an update
	info    Info
	snap    Snapshot
	base    context.Context
	stop    context.CancelFunc
	timeout time.Duration
	genSeq  int

	keys      []*keyRow
	sets      []*settingRow
	skip      listState
	noRefresh listState // no_refresh, edited in the Skip tab's second column
	// threat, updating and updateSource track threat-data lists and update progress
	// independently of config-file changes and edits. updateSource is the one source an update
	// is for, "" while it is for both.
	threat       []threatEntry
	updating     bool
	updateSource string

	tab  tabID
	sel  [tabCount]int
	top  [tabCount]int
	mode mode
	ed   *editState
	dlg  dialogState
	// notice holds up to two status lines with one display role.
	notice     []string
	noticeRole string

	width, height int
	quitting      bool

	// seen registers every stored/entered key for all output redaction.
	seen   []config.Secret
	typing config.Secret
	// red caches the redactor for the first redSeen secrets and current redTyping value;
	// growing seen invalidates it.
	red       *config.Redactor
	redSeen   int
	redTyping config.Secret
}

// Format hides model state because it contains secrets.
func (m model) Format(s fmt.State, _ rune) {
	fmt.Fprint(s, "setup.model{}")
}

// newModel loads the backend and binds running key tests to ctx.
func newModel(ctx context.Context, b Backend, o Options) (*model, error) {
	snap, err := b.Open()
	if err != nil {
		return nil, err
	}
	m := &model{b: b, o: o, width: o.Width, height: o.Height, timeout: cmp.Or(o.TestTimeout, defaultTestTimeout)}
	m.base, m.stop = context.WithCancel(ctx)
	m.info = b.Info()
	m.info.Path = sanitize.Line(m.info.Path)
	m.info.Sources = slices.Clone(m.info.Sources)
	for i, s := range m.info.Sources {
		m.info.Sources[i].Turns = sanitize.Line(s.Turns)
	}
	m.info.Procedures = slices.Clone(m.info.Procedures)
	for i, s := range m.info.Procedures {
		m.info.Procedures[i].Does = sanitize.Line(s.Does)
	}
	for _, l := range b.ThreatData() {
		m.threat = append(m.threat, threatEntry{list: l})
	}
	m.load(snap, false)
	return m, nil
}

// secret registers keys with both caller and model redactors.
func (m *model) secret(v config.Secret) {
	if v.Blank() {
		return
	}
	if !slices.Contains(m.seen, v) {
		m.seen = append(m.seen, v)
	}
	if m.o.OnSecret != nil {
		m.o.OnSecret(v.Reveal())
	}
}

// Scrub implements screen.Model: it masks every key seen by the editor.
func (m *model) Scrub(s string) string {
	if m.red == nil || m.redSeen != len(m.seen) || m.redTyping != m.typing {
		vals := make([]string, 0, len(m.seen)+1)
		for _, v := range m.seen {
			vals = append(vals, v.Reveal())
		}
		if len([]rune(m.typing.Reveal())) >= minTyped {
			vals = append(vals, m.typing.Reveal())
		}
		// Mask longer secrets before shorter substrings can split them.
		slices.SortFunc(vals, func(a, b string) int { return len(b) - len(a) })
		m.red, m.redSeen, m.redTyping = config.NewRedactor(vals...), len(m.seen), m.typing
	}
	return m.red.Redact(s)
}

// text produces one sanitised, redacted display line.
func (m *model) text(s string) string { return sanitize.Line(m.Scrub(s)) }

// load replaces the baseline and discards edits. keep preserves test state only when the key
// still matches.
func (m *model) load(snap Snapshot, keep bool) {
	old := m.keys
	m.snap = snap
	m.keys = make([]*keyRow, 0, len(m.info.Sources))
	for _, src := range m.info.Sources {
		ks := snap.Keys[src.Name]
		m.secret(ks.Value)
		row := &keyRow{src: src, orig: ks.Value, cur: ks.Value, origProblem: ks.Problem, problem: ks.Problem, record: ks.Record}
		m.genSeq++
		row.gen = m.genSeq
		if prev := findKey(old, src.Name); prev != nil {
			if keep && prev.cur == row.cur {
				row.gen, row.cancel, row.gh = prev.gen, prev.cancel, prev.gh
				if !prev.tested() {
					// The saved file record now represents this session's
					// result.
					row.result = prev.result
				}
			} else {
				prev.abandon()
			}
		}
		m.keys = append(m.keys, row)
	}
	m.sets = make([]*settingRow, 0, len(SettingKeys))
	for _, k := range SettingKeys {
		v := snap.Settings[k]
		m.sets = append(m.sets, &settingRow{key: k, orig: v, text: v.Text, set: v.Set, problem: v.Problem})
	}
	m.skip = newListState(SkipKey, snap.Skip, snap.SkipProblems, snap.SkipListProblem)
	m.noRefresh = newListState(NoRefreshKey, snap.NoRefresh, snap.NoRefreshProblems, snap.NoRefreshListProblem)
	m.ed, m.mode = nil, modeBrowse
	m.typing = ""
	m.fixScroll()
}

func findKey(rows []*keyRow, name string) *keyRow {
	for _, r := range rows {
		if r.src.Name == name {
			return r
		}
	}
	return nil
}

// abandon ends a running test of the row.
func (r *keyRow) abandon() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.gh.cancel != nil {
		r.gh.cancel()
	}
	r.cancel, r.result, r.gh = nil, nil, ghInfo{}
}

// changes counts unsaved fields, treating each of the skip and no_refresh lists as one.
func (m *model) changes() int {
	n := 0
	for _, r := range m.keys {
		if r.changed() {
			n++
		}
	}
	for _, r := range m.sets {
		if r.changed() {
			n++
		}
	}
	for _, l := range []*listState{&m.skip, &m.noRefresh} {
		if l.changed() {
			n++
		}
	}
	return n
}

// tabChanged reports whether a tab holds an unsaved change.
func (m *model) tabChanged(t tabID) bool {
	switch t {
	case tabKeys:
		return slices.ContainsFunc(m.keys, (*keyRow).changed)
	case tabSettings:
		return slices.ContainsFunc(m.sets, (*settingRow).changed)
	case tabCount, tabThreat:
	case tabSkip:
		return m.skip.changed() || m.noRefresh.changed()
	}
	return false
}

// named is msg after the name of what it is about, unless it starts with that.
func named(name, msg string) string {
	if strings.HasPrefix(msg, name) {
		return msg
	}
	return name + ": " + msg
}

// invalid finds the first validation problem on a tab.
func (m *model) invalid(t tabID) (string, bool) {
	switch t {
	case tabKeys:
		for _, r := range m.keys {
			if r.problem != "" {
				return named(r.src.Name, r.problem), true
			}
		}
	case tabSettings:
		for _, r := range m.sets {
			if r.problem != "" {
				return named(r.key, r.problem), true
			}
		}
	case tabSkip:
		for _, l := range []*listState{&m.skip, &m.noRefresh} {
			if len(l.problems) > 0 {
				p := l.problems[0]
				return l.key + ": " + p.Entry + ": " + p.Message, true
			}
			if l.list != "" {
				return named(l.key, l.list), true
			}
		}
	case tabCount, tabThreat:
	}
	return "", false
}

// edits are the changes to write.
func (m *model) edits() Edits {
	var e Edits
	set := func(k, v string) {
		if e.Set == nil {
			e.Set = map[string]string{}
		}
		e.Set[k] = v
	}
	for _, r := range m.keys {
		switch {
		case !r.keyChanged():
		case r.cur != "":
			set(KeyPrefix+r.src.Name, r.cur.Reveal())
		default:
			e.Clear = append(e.Clear, KeyPrefix+r.src.Name)
		}
		if rec, ok := m.newRecord(r); ok {
			if e.Records == nil {
				e.Records = map[string]KeyRecord{}
			}
			e.Records[r.src.Name] = rec
		}
	}
	for _, r := range m.sets {
		switch {
		case !r.changed():
		case r.set:
			set(r.key, r.text)
		default:
			e.Clear = append(e.Clear, r.key)
		}
	}
	if m.skip.changed() {
		e.Skip = m.skip.entries()
	}
	if m.noRefresh.changed() {
		e.NoRefresh = m.noRefresh.noRefreshEntries()
	}
	return e
}

// say displays at most two notice lines. A second line borrows one body row until the next
// keypress.
func (m *model) say(role string, lines ...string) {
	m.notice, m.noticeRole = nil, role
	for _, l := range lines[:min(len(lines), 2)] {
		m.notice = append(m.notice, m.text(l))
	}
}

// quit stops the editor and any running credential test.
func (m *model) quit() tea.Cmd {
	m.quitting = true
	m.stop()
	return tea.Quit
}

// Update implements screen.Model: it handles one message.
func (m *model) Update(msg tea.Msg) tea.Cmd {
	defer m.fixScroll()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyPressMsg:
		return m.onKey(msg)
	case tea.MouseMsg:
		return m.onMouse(msg)
	case tea.PasteMsg:
		m.onPaste(msg.Content)
	case testDone:
		m.onTestDone(msg)
	case ghDone:
		m.onGHDone(msg)
	case threatDone:
		m.onThreatDone(msg)
	case screen.QuitMsg:
		// nyx view was quit while there are unsaved changes, and shows this screen to ask.
		return m.askQuit()
	case screen.SwitchFailedMsg:
		m.say(screen.RoleBad, "Can't open nyx view: "+msg.Err.Error())
	case screen.BannerMsg:
		m.banner = msg.Banner
	}
	return nil
}

func (m *model) onKey(k tea.KeyPressMsg) tea.Cmd {
	m.notice = nil
	switch m.mode {
	case modeEdit:
		return m.editKey(k)
	case modeQuit:
		return m.quitKey(k)
	case modeConflict:
		return m.conflictKey(k)
	case modeBrowse:
	}
	return m.browseKey(k.String())
}

func (m *model) browseKey(s string) tea.Cmd {
	switch s {
	case "q", "esc", "ctrl+c":
		return m.askQuit()
	case "ctrl+s":
		return m.save(false)
	case "tab", "right":
		m.tab = tabID(screen.CycleTab(int(m.tab), int(tabCount), 1))
	case "shift+tab", "left":
		m.tab = tabID(screen.CycleTab(int(m.tab), int(tabCount), -1))
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "pgup":
		m.move(-5)
	case "pgdown":
		m.move(5)
	case "enter":
		if m.tab == tabThreat {
			return m.updateSelected()
		}
		m.activate()
	case "space":
		if m.tab == tabSkip {
			m.activate()
		}
	case "r":
		if m.tab == tabSkip {
			m.toggleRefresh()
		}
	case "t":
		if m.tab == tabKeys {
			return m.startTest()
		}
	case "u":
		if m.tab == tabThreat {
			return m.startUpdate("")
		}
	case "x", "delete":
		return m.clearRow()
	case "V":
		return screen.Switch
	}
	return nil
}

// rows is the number of selectable rows on a tab.
func (m *model) rows(t tabID) int {
	switch t {
	case tabKeys:
		return len(m.keys)
	case tabSettings:
		return len(m.sets)
	case tabSkip:
		return len(m.info.Procedures) + len(m.skipExtras())
	case tabThreat:
		return len(m.threat)
	case tabCount:
	}
	return 0
}

func (m *model) move(d int) {
	n := m.rows(m.tab)
	m.sel[m.tab] = max(0, min(m.sel[m.tab]+d, n-1))
}

// activate is enter on the selected row.
func (m *model) activate() {
	i := m.sel[m.tab]
	switch m.tab {
	case tabKeys:
		m.ed = &editState{tab: tabKeys, row: i, f: screen.NewField(true, "")}
		m.mode = modeEdit
	case tabSettings:
		m.ed = &editState{tab: tabSettings, row: i, f: screen.NewField(false, m.sets[i].text)}
		m.mode = modeEdit
	case tabSkip:
		switch {
		case i < len(m.info.Procedures):
			m.skip.toggle(m.info.Procedures[i].Name)
		case m.skipExtras()[i-len(m.info.Procedures)].entry >= 0:
			m.say(screen.RoleHelp, "Press x to remove this entry")
		default:
			m.say(screen.RoleHelp, "Press x to clear this problem")
		}
	case tabThreat, tabCount:
	}
}

// clearRow is x or delete on the selected row.
func (m *model) clearRow() tea.Cmd {
	i := m.sel[m.tab]
	switch m.tab {
	case tabKeys:
		return m.setKey(m.keys[i], "")
	case tabSettings:
		r := m.sets[i]
		r.text, r.set, r.problem = "", false, ""
	case tabSkip:
		m.clearSkip(i)
	case tabThreat, tabCount:
	}
	return nil
}

// clearSkip removes one invalid entry, clears a list conflict or turns a skipped procedure back
// on.
func (m *model) clearSkip(i int) {
	procedures := len(m.info.Procedures)
	if i < procedures {
		if name := m.info.Procedures[i].Name; slices.Contains(m.skip.on, name) {
			m.skip.toggle(name)
		}
	} else if x := m.skipExtras()[i-procedures]; x.entry >= 0 {
		x.l.problems = slices.Delete(x.l.problems, x.entry, x.entry+1)
	} else {
		x.l.list = ""
	}
	m.move(0)
}

// toggleRefresh is r on a procedure's row: whether a plain re-run refreshes it.
func (m *model) toggleRefresh() {
	if i := m.sel[tabSkip]; i < len(m.info.Procedures) {
		m.noRefresh.toggle(m.info.Procedures[i].Name)
	}
}

// setKey cancels tests and discards results when their key changes. It returns the check of gh's
// sign-in that a change to a blank value starts.
func (m *model) setKey(r *keyRow, v config.Secret) tea.Cmd {
	r.problem = ""
	if v == r.cur {
		return nil
	}
	r.abandon()
	m.genSeq++
	r.gen, r.cur = m.genSeq, v
	return m.checkGH()
}

func (m *model) editKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "enter":
		return m.accept()
	case "esc":
		m.endEdit()
	case "ctrl+c":
		m.endEdit()
		return m.askQuit()
	default:
		if m.ed.f.Key(k) {
			m.typed()
		}
	}
	return nil
}

func (m *model) onPaste(content string) {
	if m.mode != modeEdit {
		return
	}
	if !utf8.ValidString(content) {
		m.say(screen.RoleBad, "The pasted text is not valid UTF-8")
		return
	}
	m.ed.f.Insert(content)
	m.typed()
}

// typed registers every intermediate secret so panics cannot expose partially entered keys.
func (m *model) typed() {
	if m.ed.tab != tabKeys {
		return
	}
	v := config.Secret(m.ed.f.Text())
	m.typing = v
	if len([]rune(v.Reveal())) >= minTyped && !v.Blank() && m.o.OnSecret != nil {
		m.o.OnSecret(v.Reveal())
	}
}

// endEdit registers an abandoned entry long enough to be a key; accept registers the key itself.
func (m *model) endEdit() {
	if len([]rune(m.typing.Reveal())) >= minTyped {
		m.secret(m.typing)
	}
	m.typing = ""
	m.ed, m.mode = nil, modeBrowse
}

// accept is enter in a field.
func (m *model) accept() tea.Cmd {
	raw := strings.TrimSpace(m.ed.f.Text())
	i := m.ed.row
	if m.ed.tab == tabKeys {
		v := config.Secret(raw)
		m.secret(v)
		cmd := m.setKey(m.keys[i], v)
		m.endEdit()
		return cmd
	}
	r := m.sets[i]
	if raw == "" {
		r.text, r.set, r.problem = "", false, ""
		m.endEdit()
		return nil
	}
	val, err := m.b.Check(r.key, raw)
	if err != nil {
		m.say(screen.RoleBad, err.Error())
		return nil
	}
	r.text, r.set, r.problem = val, true, ""
	m.endEdit()
	return nil
}

// startTest starts a test of the selected key.
func (m *model) startTest() tea.Cmd {
	r := m.keys[m.sel[tabKeys]]
	switch {
	case r.testing():
		return nil
	case r.usesGH():
		return m.testGH(r)
	case r.cur.Blank():
		m.say(screen.RoleCaution, "There is no key to test: enter one first")
		return nil
	}
	ctx, cancel := context.WithTimeout(m.base, m.timeout)
	r.cancel, r.result = cancel, nil
	name, gen, key, b := r.src.Name, r.gen, r.cur, m.b
	return func() tea.Msg { // root.Update makes it safe
		defer cancel()
		res := b.Test(ctx, name, key)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			res = TestResult{Status: TestUnknown, Reason: "timed out"}
		}
		return testDone{source: name, gen: gen, res: res}
	}
}

// checkGH starts a check of gh's sign-in for each row that shows it and has neither an answer nor
// a check running: as setup opens, when a row becomes blank and after a reload or save.
func (m *model) checkGH() tea.Cmd {
	var cmds []tea.Cmd
	for _, r := range m.keys {
		if r.usesGH() && !m.ghSkipped(r) && !r.gh.running() && r.gh.state == nil {
			cmds = append(cmds, m.askGH(r, false))
		}
	}
	return tea.Batch(cmds...)
}

// testGH is t on a row that shows gh's sign-in: it asks gh again and tests its token. A skipped
// procedure runs no gh and sends nothing.
func (m *model) testGH(r *keyRow) tea.Cmd {
	switch {
	case m.ghSkipped(r):
		m.say(screen.RoleCaution, ghSkippedText(r))
		return nil
	case r.gh.running():
		return nil
	}
	return m.askGH(r, true)
}

// askGH starts one call of the backend's GHSignIn for r.
func (m *model) askGH(r *keyRow, test bool) tea.Cmd {
	ctx, cancel := context.WithTimeout(m.base, m.timeout)
	r.gh.cancel, r.gh.token = cancel, nil
	name, gen, b := r.src.Name, r.gen, m.b
	return func() tea.Msg { // root.Update makes it safe
		defer cancel()
		state, res := b.GHSignIn(ctx, test)
		if test && state.State == GHSignedIn && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			res = &TestResult{Status: TestUnknown, Reason: "timed out"}
		}
		return ghDone{source: name, gen: gen, state: state, res: res}
	}
}

// ghDone is the end of a call of GHSignIn.
type ghDone struct {
	source string
	gen    int
	state  GHState
	res    *TestResult
}

func (m *model) onGHDone(d ghDone) {
	r := findKey(m.keys, d.source)
	if r == nil || r.gen != d.gen {
		return
	}
	state := d.state
	state.Problem = m.text(state.Problem)
	r.gh.cancel, r.gh.state, r.gh.token = nil, &state, nil
	if d.res != nil {
		res := *d.res
		res.Reason = m.text(res.Reason)
		r.gh.token = &res
	}
}

// testDone is the end of a key test.
type testDone struct {
	source string
	gen    int
	res    TestResult
}

func (m *model) onTestDone(d testDone) {
	r := findKey(m.keys, d.source)
	if r == nil || r.gen != d.gen {
		return
	}
	res := d.res
	res.Reason = m.text(res.Reason)
	r.cancel, r.result = nil, &res
}

// threatDone carries an asynchronous update result.
type threatDone struct{ res ThreatResult }

// updateSelected handles enter on the Threat data tab: it updates the selected list's source.
func (m *model) updateSelected() tea.Cmd {
	i := m.sel[tabThreat]
	if i >= len(m.threat) {
		return nil
	}
	return m.startUpdate(m.threat[i].list.Source)
}

// startUpdate updates source, or both sources for "" (u on the Threat data tab). Quitting
// cancels through the base context; the backend bounds individual requests. Without a storage
// directory it displays the reason instead of starting work. One update runs at a time.
func (m *model) startUpdate(source string) tea.Cmd {
	switch {
	case m.updating:
		return nil
	case m.info.ThreatUnavailable != "":
		m.say(screen.RoleCaution, m.info.ThreatUnavailable)
		return nil
	}
	m.updating, m.updateSource = true, source
	for i := range m.threat {
		if m.updatingList(m.threat[i].list) {
			m.threat[i].text = ""
		}
	}
	ctx, b := m.base, m.b
	return func() tea.Msg { // root.Update makes it safe
		return threatDone{res: b.UpdateThreatData(ctx, source)}
	}
}

// updatingList reports whether the running update is for l's source.
func (m *model) updatingList(l ThreatList) bool {
	return m.updating && (m.updateSource == "" || m.updateSource == l.Source)
}

// onThreatDone updates rows present in the result and preserves omitted rows.
func (m *model) onThreatDone(d threatDone) {
	m.updating, m.updateSource = false, ""
	for i := range m.threat {
		row := &m.threat[i]
		j := slices.IndexFunc(d.res.Lists, func(r ThreatListResult) bool {
			return r.Source == row.list.Source && r.List == row.list.List
		})
		if j < 0 {
			continue
		}
		r := d.res.Lists[j]
		row.list, row.outcome, row.text = r.ThreatList, r.Outcome, r.Text
	}
}

// askQuit is q, esc or ctrl+c.
func (m *model) askQuit() tea.Cmd {
	if m.changes() == 0 {
		return m.quit()
	}
	m.mode = modeQuit
	return nil
}

func (m *model) quitKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "s":
		return m.save(true)
	case "d":
		return m.quit()
	case "esc":
		m.mode = modeBrowse
	}
	return nil
}

// save applies edits and optionally quits after success.
func (m *model) save(thenQuit bool) tea.Cmd {
	if why, bad := m.firstInvalid(); bad {
		m.say(screen.RoleBad, "Cannot save while a value is invalid:", why)
		return nil
	}
	// Saving may add missing "not tested" records, but that alone does not mark the editor
	// changed.
	if m.changes() == 0 {
		m.say(screen.RoleHelp, "No changes to save")
		return nil
	}
	snap, err := m.b.Save(m.snap, m.edits())
	return m.saved(snap, err, thenQuit)
}

func (m *model) firstInvalid() (string, bool) {
	for t := range tabCount {
		if why, bad := m.invalid(t); bad {
			return why, true
		}
	}
	return "", false
}

// saved handles Save/Overwrite results.
func (m *model) saved(snap Snapshot, err error, thenQuit bool) tea.Cmd {
	switch {
	case err == nil:
		m.load(snap, true)
		if thenQuit {
			return m.quit()
		}
		m.say(screen.RoleGood, "Saved "+m.info.Path)
		return m.checkGH()
	case errors.Is(err, ErrConflict):
		m.dlg = dialogState{thenQuit: thenQuit}
		m.mode = modeConflict
	default:
		m.mode = modeBrowse
		m.say(screen.RoleBad, "Could not save: "+err.Error(), "File: "+m.info.Path)
	}
	return nil
}

func (m *model) conflictKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "r":
		return m.reload()
	case "o":
		snap, err := m.b.Overwrite(m.edits())
		return m.saved(snap, err, m.dlg.thenQuit)
	case "esc":
		m.mode = modeBrowse
	}
	return nil
}

// reload discards edits only after successfully reading a valid file.
func (m *model) reload() tea.Cmd {
	snap, err := m.b.Open()
	var fe *FileError
	switch {
	case errors.As(err, &fe):
		m.dlg.path, m.dlg.problems = fe.Path, fe.Problems
	case err != nil:
		m.dlg.path, m.dlg.problems = m.info.Path, []string{err.Error()}
	default:
		m.load(snap, false)
		m.say(screen.RoleGood, "Reloaded "+m.info.Path)
		return m.checkGH()
	}
	return nil
}
