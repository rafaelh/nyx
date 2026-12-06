---
name: spec-simplify
description: >
  Run /simplify on every file changed on the branch, in a forked context. Use during spec-develop,
  after the tests pass.
context: fork
background: false
model: opus
metadata:
  version: "1.6"
---

Don't stash, reset or commit.

1. Find the change: every file that differs from the base commit on the first line of `## Develop`
   in the specification file at $ARGUMENTS (if there is none, the merge-base with the default
   branch, usually `main`), whether committed, uncommitted or untracked. Run `git add -N` on
   untracked files so they show in the diff, then list the files with
   `git diff --name-only <base>`.

2. Run /simplify on the source files among them. Leave out tests (`_test.go`), `testdata/` and
   the specification file. Most of a change's lines are tests, and `/spec-verify` reviews them
   alongside the source they test. Shared test helpers that aren't `_test.go` files stay in. Wait until every reviewer it starts has reported, then apply or
   reject each finding yourself. Don't move on while any reviewer is still running.

3. Add a short `## Simplify` section at the end of `# Implementation` in the specification file at
   $ARGUMENTS that says what was fixed and what was skipped: one line each, with similar items
   grouped into one line, in 15 lines or fewer. If `/spec-develop` took the
   `implemented` save point (`git rev-parse --verify -q refs/spec/<spec name>/implemented`, where
   `<spec name>` is the spec file's name without `.md`), check the section against
   `git diff <that ref>`, which is exactly what you changed apart from the spec file.

4. Only once steps 2 and 3 are done, return a short list of what was fixed and what was skipped.
   A status line such as "the reviewers are running" is not a result.
