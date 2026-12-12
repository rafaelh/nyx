---
name: spec-verify
description: >
  Verify that a specification file has been implemented correctly, then simplify and review the
  change and fix what that finds. Use after a specification has been implemented.
argument-hint: Which spec.md are we verifying?
context: fork
background: false
model: opus
metadata:
  version: "1.8"
---

Check that the specification file at $ARGUMENTS has been implemented correctly. If no complete
specification file was supplied, say which file is missing and stop. Don't stash, reset or commit:
`/spec-develop` holds the frozen tests in the index and commits the change once, after you return.
Take the time the review needs. Don't return until every sub-agent you, or a skill you run, started
has reported and its findings are handled; a status line is not a result.

The implementation is every file that differs from the base commit on the first line of
`## Develop` (if there is none, the merge-base with the default branch, usually `main`), whether
committed, uncommitted or untracked. Run `git add -N` on untracked files so they show in the diff,
then list the files with `git diff --name-only <base>`.

Judge the implementation against the goal, the behaviours (as amended) and `## Out of scope`. Use
`# Design` only as a map to find the code, and read the docs listed under `## Conventions`. Treat
`# Implementation` as claims to check, not as evidence. A behaviour, or part of one, listed under
`## Known limitations` is not met, or only partly met, unless `## Out of scope` shows the user
agreed to leave it out.

Confirm each fact that `## Known limitations` lists as *unconfirmed*, and each *assumed* fact in
`## External facts` that a behaviour rests on, with a read-only probe where you can: fetch the
source, read the docs, or make a read call. A fact that turns out wrong is a discrepancy.

Report any discrepancies between the specification and the implementation, including missing
behaviours, incorrect behaviours, or any other issues that prevent the implementation from meeting
the specification.

Write `# Verification` in the specification file, using the skeleton's headings. Under
`## Result`, briefly describe to what degree the code met each behaviour and the goal.

Check the frozen tests before the review changes anything. `## Develop` lists them, and
`git diff -- <frozen test files>` shows every change since they were frozen. Apart from added
tests, each change must be one that `## Develop` records as a fix to a test that couldn't pass, and
the test must still pin everything its behaviour asks for. A change that isn't recorded, loosens a
test or drops a check its behaviour asks for is a discrepancy: report it under `## Result`.

Keep passing output out of your context and the subagents': filter tests, vet and lint to what
failed and the exit code, as the output rule in `.claude/skills/spec-develop/SKILL.md` does.

Then simplify, review and fix the implementation, in batches when it is too large for one pass:
1. **Take a save point.** Run `.claude/skills/spec-develop/scripts/save-point.sh <spec file> before-review`.
   It stores the working tree as `refs/spec/<spec name>/before-review` (`<spec name>` is the spec
   file's name without `.md`) and leaves HEAD and the index alone. Everything the batches change is
   then `git diff refs/spec/<spec name>/before-review`, once `git add -N .` has run.

2. **Plan the batches.** Split the change by package and by what the files do, so each batch is a
   coherent review that fits one subagent's context; keep `_test.go` files with the source they
   test. Leave the file contents to the batches, so your context stays free for managing them.
   Tell the user the batches and which run in parallel.

3. **Decide the order.** Two batches can run in parallel only if they are in different packages and
   neither package imports the other, directly or through another package in the implementation,
   since a half-finished edit in one would break the other's build. All other batches run one after
   another: start the next once the previous one has reported. While batches run in parallel, each
   one owns its files, and no other agent edits them.

4. **Simplify, then review, each batch.** For one batch, skip the subagent and do this yourself,
   under the same rules on tests and git. Otherwise launch a subagent per batch that first calls
   the Skill tool with `skill: "simplify"` on its files and applies what it finds, then calls it
   with `skill: "code-review"` and `args: "high --fix <files>"`. Its prompt must:
   - list the files it owns, the files owned by batches running now, and the files of batches
     still to come;
   - forbid edits to files owned by a batch running now: if a fix needs one, describe the change
     in the report and leave it unfixed. It may make the smallest edit a fix needs to a file of a
     batch still to come, and must list it;
   - forbid edits to, deletions of or merges between tests in the files `## Develop` lists as
     frozen, since those tests pin the spec's behaviours; adding a test to a frozen file is fine;
   - ask it to run `go test` on its own packages only (no `./...`, no `-race`) and make it pass,
     with its output filtered as above. If a build fails in a package it doesn't own, it must not
     fix that package: it waits a minute, retries once, and reports the failure if it persists;
   - forbid any git operation (no commits, staging, stashing or checkouts), since you own git and
     the frozen tests sit in the index;
   - ask for a final report with: each finding fixed (`file:line` and the defect, and whether it
     has a test), each finding skipped and why, the exact list of files it modified, and the test
     results.

When you are finished:
- Run `git add -N .`, then `git diff --stat` against the save point: that is what the batches
  changed, apart from the spec file. Compare it with the modified-file lists in the reports. A file
  in the diff that no report lists holds a fix you must find and check like the others. If two
  parallel batches touched the same file, read its diff and check that both sets of edits survived
  and fit together.
- Check each fix the batches applied against the spec. Undo any fix that changes behaviour the spec
  doesn't ask for or edits a test that pins a behaviour, and list it as left unfixed. If it is the
  only change to its file, restore the file with
  `git restore --source=refs/spec/<spec name>/before-review --worktree -- <file>`; otherwise revert
  that part by hand. Never restore the spec file.
- Confirm the tests still pass. If a batch's fix broke a test, fix it before continuing.
- Write a short `## Code review` section from the diff against the save point, checked against the
  reports. Say what was simplified and fixed, which behaviour each fix touched, and what was left
  unfixed and why: one line each, with similar items grouped into one line, in 20 lines or fewer.
- Rewrite `# Follow-ups` as the last section of the file. Gather everything left for a person from
  every section of the file into three numbered lists, under these bold labels, and leave out any
  label with nothing under it. If there is nothing at all, write "None."
  - **Decisions:** choices only the user can make. For each one, give the options, your
    recommendation, and the exact file and function each option changes.
  - **Deferred work:** work that outlasts this spec, such as a test that also fails on the base, a
    bug outside the change, or a design question for a later spec. If the project's list of known
    deferred work already has the item, say so instead of describing it again.
  - **Manual steps:** what a person must do by hand, such as live runs, account settings and
    checks on another platform, each with the exact command or place to do it.
- Return a short summary of what was fixed and what was skipped, then the follow-ups as written,
  and stop.
