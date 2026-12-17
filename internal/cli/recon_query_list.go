package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/recon/query"
)

// listMeta is the meta of the engagement list, which has no single engagement: each entry has its
// own run info.
type listMeta struct {
	Count  int         `json:"count"`
	Errors []errorLine `json:"errors"`
}

// listEnvelope is the --json result of the engagement list.
type listEnvelope struct {
	Data []query.ListEntry `json:"data"`
	Meta listMeta          `json:"meta"`
}

// runList lists the engagements in the output directory: each one's inputs, last run and finding
// counts. It reads only the state databases, read-only, and an engagement it can't read is listed
// with its error and makes the call exit PARTIAL.
func runList(ctx context.Context, inv *invocation, cmd *cobra.Command, o *queryOptions, args []string) error {
	probs := inv.problems()
	if len(args) > 0 {
		probs.Add("", "", fmt.Sprintf("list takes no arguments, got %q", args[0]), "nyx recon list --output-dir <directory>")
	}
	settings, red := inv.loadSettings(cmd.Flags(), o.configPath, probs)
	if err := probs.Err(); err != nil {
		return err
	}
	entries := query.List(settings.OutputDir)
	if ctx.Err() != nil {
		return context.Cause(ctx) // a signal while reading: write nothing
	}
	env := listEnvelope{Data: entries, Meta: listMeta{Count: len(entries), Errors: []errorLine{}}}
	var failed []query.ListEntry
	for _, e := range entries {
		if e.Error != "" {
			failed = append(failed, e)
			env.Meta.Errors = append(env.Meta.Errors, newErrorLine(&clierr.Error{Code: clierr.Unexpected,
				Message: e.Name + ": " + e.Error, Input: map[string][]string{"engagement": {e.Name}}}, red))
		}
	}
	if err := inv.writeAnswer(red, env, func() string { return listText0(settings.OutputDir, entries) }); err != nil {
		return err
	}
	if len(failed) == 0 {
		return nil
	}
	final := &clierr.Error{Code: clierr.Partial, Hint: "check that each engagement's .nyx/state.db is a nyx state database",
		Message: fmt.Sprintf("%d of %d engagements could not be read", len(failed), len(entries))}
	for _, f := range failed {
		final.Targets = append(final.Targets, clierr.Target{Input: f.Name, Message: f.Error, Code: clierr.Unexpected})
	}
	return final
}

// listText0 writes the list as text, one block for each engagement.
func listText0(dir string, entries []query.ListEntry) string {
	d := &textDoc{}
	if len(entries) == 0 {
		d.line("No engagements in %s", dir)
		return d.String()
	}
	d.line("%d %s in %s", len(entries), plural(len(entries), "engagement", "engagements"), dir)
	d.blank()
	for _, e := range entries {
		d.line("%s", e.Name)
		if e.Error != "" {
			d.line("  cannot be read: %s", e.Error)
			d.blank()
			continue
		}
		var inputs []string
		for _, in := range e.Inputs {
			inputs = append(inputs, in.Value+" ("+in.Type+")")
		}
		d.line("  inputs: %s", listText(inputs))
		d.line("  exclusions: %s", listText(e.Exclusions))
		d.line("  last run: %s", runStatusText(*e.Run))
		files := filesText(e.Files)
		if behind := behindText(e.Files, *e.Run); behind != "" {
			files += "; " + behind
		}
		d.line("  output files: %s", files)
		var counts []string
		for _, sev := range query.FindingSeverities {
			counts = append(counts, fmt.Sprintf("%d %s", e.Findings[sev], sev))
		}
		d.line("  findings: %s", strings.Join(counts, ", "))
		d.blank()
	}
	return d.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
