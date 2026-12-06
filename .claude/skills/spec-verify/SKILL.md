---
name: spec-verify
description: >
  Verify that a specification file has been implemented correctly. Use after a specification has
  been implemented.
argument-hint: Which spec.md are we verifying?
context: fork
background: false
model: opus
metadata:
  version: "1.6"
---

Check that the specification file at $ARGUMENTS has been implemented correctly. If no complete
specification file was supplied, say which file is missing and stop. Don't stash, reset or commit,
and don't move the file: `/spec-develop` settles the follow-ups with the user and commits. Your
only git writes are `git add -N` and the save point below.
Don't return until every sub-agent you, or a skill you run, started has reported and its findings
are handled; a status line is not a result.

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

Run tests, vet and lint, yours and the subagents', so they print only what failed, then the exit
code: `<command> 2>&1 | grep -vE '^(ok |\? |PASS$)' | tail -60; echo "exit ${PIPESTATUS[0]}"`. If
the output is cut off or doesn't show why a test failed, rerun only that test, with `-v` if needed.

Then launch subagents to review and fix the implementation in batches:
1. **Take a save point.** Run `.claude/skills/spec-develop/scripts/save-point.sh <spec file> before-review`.
   It stores the working tree as `refs/spec/<spec name>/before-review` (`<spec name>` is the spec
   file's name without `.md`) and leaves HEAD and the index alone. Everything the batches change is
   then `git diff refs/spec/<spec name>/before-review`, once `git add -N .` has run.

2. **Plan the batches.** List the files in the implementation with their line counts (`wc -l`);
   don't read their contents, so your context stays free for managing the subagents. Size batches by
   non-test source lines (roughly 1,000 per batch) and treat `_test.go` files as context for the
   batch whose source they test. Group by package and by what files do (for example parsing, input
   handling, rendering) before balancing sizes. Tell the user the batches and which run in parallel.

3. **Decide the order.** Two batches can run in parallel only if they are in different packages and
   neither package imports the other, directly or through another package in the implementation.
   All other batches run one after another: start the next once the previous one has reported.
   While batches run in parallel, each one owns its files, and no other agent edits them.

4. **Launch a subagent per batch.** If there is only one batch, skip the subagent: call the Skill
   tool yourself with the arguments below, and follow the same rules on tests and git. Otherwise,
   each subagent calls the Skill tool with `skill: "code-review"` and
   `args: "high --fix <files>"`. Its prompt must:
   - list the files it owns, the files owned by batches running now, and the files of batches
     still to come;
   - forbid edits to files owned by a batch running now: if a fix needs one, describe the change
     in the report and leave it unfixed. It may make the smallest edit a fix needs to a file of a
     batch still to come, and must list it;
   - ask it to run `go test` and `go vet` on its own packages only (no `./...`, no `-race`) and
     make them pass, with their output filtered as above. If a build fails in a package it doesn't own, it must not fix that package: it
     waits a minute, retries once, and reports the failure if it persists;
   - forbid any git operation (no commits, staging, stashing or checkouts);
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
- Confirm the tests still pass. If a code-review fix broke a test, fix it before continuing.
- Write a short `## Code review` section from the diff against the save point, checked against the
  reports. Say what was fixed, which behaviour each fix touched, and what was left unfixed and why:
  one line each, with similar items grouped into one line, in 20 lines or fewer.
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
