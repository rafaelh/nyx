package cli

import (
	"strings"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
	"github.com/rafaelh/nyx/internal/term/layout"
)

// filesShort is the files topic's summary in the root help.
const filesShort = "The files a recon run writes: each column, and which columns name the same asset"

// filesIntro and joinsIntro open the file map's two parts.
const (
	filesIntro = "The files nyx recon writes to an engagement's directory, in the order nyx view shows them. A file is " +
		"there only when it has rows. A column that is a list joins its values with the separator shown beside it."
	runColumnsIntro = "Every CSV ends with these columns. Rows from earlier runs stay in the file, so read current " +
		"to tell what nyx observes now from history."
	joinsIntro = "Columns of different files that describe the same asset. Each group is one key: hostname, address, " +
		"address:port, origin (scheme, host and port) or url. Make a value into the key as its member says, then match " +
		"keys exactly."
)

// fileMapData is the data of nyx help files --json.
type fileMapData struct {
	Files []fileMapFile `json:"files"`
	Joins []fileMapJoin `json:"joins"`
}

// fileMapFile is a file of the file map.
type fileMapFile struct {
	Name    string          `json:"name"`
	Format  string          `json:"format"`
	Doc     string          `json:"doc"`
	Columns []fileMapColumn `json:"columns"`
}

// fileMapColumn is a column of a file. Separator is null unless the column is a list.
type fileMapColumn struct {
	Name      string  `json:"name"`
	Doc       string  `json:"doc"`
	Separator *string `json:"separator"`
}

// fileMapJoin is a join group of the file map.
type fileMapJoin struct {
	Key     string          `json:"key"`
	Members []fileMapMember `json:"members"`
}

// fileMapMember is a member of a join group.
type fileMapMember struct {
	File    string   `json:"file"`
	Columns []string `json:"columns"`
	How     string   `json:"how"`
}

// filesData is the data of nyx help files --json: every file the schema describes, the columns of
// each CSV in order with the RunColumns last, and the schema's join groups.
func filesData() any {
	var data fileMapData
	for _, f := range schema.Files() {
		out := fileMapFile{Name: f.Name, Format: "txt", Doc: f.Doc, Columns: []fileMapColumn{}}
		if f.Format == schema.CSV {
			out.Format = "csv"
			for _, c := range f.Columns {
				col := fileMapColumn{Name: c.Name, Doc: c.Doc}
				if c.Sep != "" {
					col.Separator = &c.Sep
				}
				out.Columns = append(out.Columns, col)
			}
			for _, name := range schema.RunColumns {
				out.Columns = append(out.Columns, fileMapColumn{Name: name, Doc: schema.RunColumnDoc(name)})
			}
		}
		data.Files = append(data.Files, out)
	}
	for _, j := range schema.Joins() {
		out := fileMapJoin{Key: j.Key}
		for _, m := range j.Members {
			out.Members = append(out.Members, fileMapMember{File: m.File, Columns: m.Columns, How: m.How})
		}
		data.Joins = append(data.Joins, out)
	}
	return data
}

// columnRow is a row of a column list: the column's name, and its description with the
// separator of a list.
func columnRow(name, doc, sep string, width int) commandRow {
	if sep != "" {
		doc += " (a list, separated by " + `"` + sep + `")`
	}
	return commandRow{lead: "  ", name: name, gap: strings.Repeat(" ", width-len(name)+2), summary: doc}
}

// filesBlocks lays the file map out as help blocks: each file with its description and a row for
// each column, the columns every CSV ends with, and then the join groups, each member under the
// way its value becomes the key.
func filesBlocks() []helpBlock {
	width := 0
	for _, f := range schema.Files() {
		for _, c := range f.Columns {
			width = max(width, len(c.Name))
		}
	}
	for _, name := range schema.RunColumns {
		width = max(width, len(name))
	}
	var b helpBuilder
	b.add(blockParagraph, reflow([]string{filesIntro}, guideColumns)...)
	for _, f := range schema.Files() {
		b.blank()
		b.heading(f.Name + ":")
		b.add(blockParagraph, reflow([]string{"  " + f.Doc}, guideColumns)...)
		var rows []commandRow
		for _, c := range f.Columns {
			rows = append(rows, columnRow(c.Name, c.Doc, c.Sep, width))
		}
		if len(rows) > 0 {
			b.commands(rows)
		}
	}
	b.blank()
	b.heading("Columns every CSV ends with:")
	b.add(blockParagraph, reflow([]string{"  " + runColumnsIntro}, guideColumns)...)
	var rows []commandRow
	for _, name := range schema.RunColumns {
		rows = append(rows, columnRow(name, schema.RunColumnDoc(name), "", width))
	}
	b.commands(rows)
	b.blank()
	b.heading("Columns that describe the same asset:")
	b.add(blockParagraph, reflow([]string{"  " + joinsIntro}, guideColumns)...)
	for _, j := range schema.Joins() {
		b.blank()
		b.heading("Key " + j.Key + ":")
		var hows []string
		byHow := map[string][]string{}
		for _, m := range j.Members {
			if _, ok := byHow[m.How]; !ok {
				hows = append(hows, m.How)
			}
			byHow[m.How] = append(byHow[m.How], "    "+m.File+"."+strings.Join(m.Columns, "+"))
		}
		for _, how := range hows {
			b.add(blockParagraph, reflow([]string{"  " + strings.ToUpper(how[:1]) + how[1:] + ":"}, guideColumns)...)
			b.add(blockUsage, byHow[how]...)
		}
	}
	return b.blocks
}

// filesHelp is the files topic for s: every file nyx recon writes, its columns, and the columns of
// different files that name the same asset.
func filesHelp(s layout.Stream) string { return renderHelp(filesBlocks(), s) }
