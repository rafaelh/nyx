---
name: spec-simplify
description: >
  Run /simplify on every file changed on the branch, in a forked context. Use during spec-develop,
  after the tests pass.
context: fork
background: false
model: opus
metadata:
  version: "1.7"
---

Don't stash, reset or commit.

When the environment gets in the way (the sandbox blocks a command, a credential or tool fails, a
tool behaves unlike its docs, or an instruction here doesn't fit the case), append one line to the
shared skill-friction log before moving on, and still report the problem in your result:
`uv run --frozen security-ops-agent-friction --skill spec-simplify --target <tool, or SKILL>
--note "<what happened and what it blocked>" --repro "<the command>"`.

1. Find the change: every file that differs from the base commit, whether committed, uncommitted
   or untracked. The base is the `Base commit:` line of `## Develop` in the specification file at
   $ARGUMENTS; if there is none, use `git merge-base <default branch> HEAD`, where the default
   branch is usually `main`. Run `git add -N` on untracked files so they show in the diff, then
   list the files with `git diff --name-only <base>`.

2. Run /simplify on those files. Wait until every reviewer it starts has reported, then apply or
   reject each finding yourself. Don't move on while any reviewer is still running. Reject any
   finding that edits, deletes or merges a test in a file `## Develop` lists as frozen, and record
   it as skipped: those tests pin the spec's behaviours. Adding a test to a frozen file is fine.

3. Add a short `## Simplify` section at the end of `# Implementation` in the specification file at
   $ARGUMENTS that says what was fixed and what was skipped.

4. Only once steps 2 and 3 are done, return a short list of what was fixed and what was skipped.
   A status line such as "the reviewers are running" is not a result.
