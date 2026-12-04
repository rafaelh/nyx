---
name: extended-code-review
description: Review a directory or package too large for one pass. Splits it into batches, runs /code-review --fix on each batch in subagents, and commits each batch's fixes. Use when the user wants a detailed review and fix of a whole package or directory.
metadata:
  version: 1.1
---

Arguments: $ARGUMENTS

The arguments are a path, optionally preceded by an effort level (`low`, `medium`, `high`, `xhigh`;
default `high`). If no path or equivalent instructions are given, ask for one and stop.

# Steps

1. **Plan the batches.** List the files under the path with their line counts (`wc -l`); don't read
   their contents, so your context stays free for managing the subagents. Size batches by non-test
   source lines (roughly 1,000 per batch) and treat `_test.go` files as context for the batch whose
   source they test. Group by package and by what files do (for example parsing, input handling,
   rendering) before balancing sizes. Tell the user the batches and which run in parallel.

2. **Decide the order.** Batches in different packages with no shared code can run in parallel.
   Batches in the same package, or where one package's fix could change an API the other uses, run
   one after another: start the next once the previous one is committed.

3. **Launch a subagent per batch.** Each subagent calls the Skill tool with `skill: "code-review"`
   and `args: "<level> --fix <files>"`. Its prompt must:
   - say it may go beyond the batch if fixing an issue properly needs it, naming the other batches
     (running now or later) so it keeps edits to their files minimal and calls them out;
   - ask for a regression test with each fix, or a stated reason when there isn't one;
   - ask it to run the affected package tests (no `-race`) and `go vet`, and make them pass;
   - forbid any git operation (no commits, staging, stashing or checkouts);
   - ask for a final report with: each finding fixed (`file:line` and the defect, and whether it
     has a test), each finding skipped and why, the exact list of files it modified, and the test
     results.

   Run parallel batches with `isolation: "worktree"`. Sequential batches can share the main
   working tree.

4. **Commit each batch as it reports back.**
   - Check that the changed files match the reported list, and read the diff of any change whose
     description doesn't obviously match its effect.
   - Re-run the affected tests (`-count=1`).
   - Commit only the reported files with a conventional commit (`fix:` for defects, `refactor:` or
     `docs:` where nothing behaves differently) whose body lists each fix.
   - For a worktree batch, commit in its worktree, then cherry-pick the commit onto the current
     branch, resolve any conflict, re-run the tests and remove the worktree.

5. **Verify the whole.** Once every batch is committed, run `make test` (with `-race`) and
   `make lint`. Fix anything they find in a further commit.

6. **Summarise.** For each commit, give its hash and subject and the fixes it made, noting any fix
   without a regression test. Then list the skipped findings that need the user's decision (a
   design choice, a change to an output format, a fix blocked by an invariant), with where the fix
   would go, and offer to record them in `docs/todo.md`.
