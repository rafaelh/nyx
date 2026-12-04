---
name: extended-code-review
description: Iterate through a volume of code and provide detailed fixes.
metadata:
  version: 1.0
---

Read the @ARGUMENTS for a path provided by the user. If the user doesn't provide a path or equivalent instructions, ask for one and stop.

# Steps

1. Read the contents of the path and and sizes of the files. Use this to group the files up into equivalent sized batches for review, optimizing the size for effective, detailed code review.
2. Retain your context for managing sub-agents. Launch subagents with `/code-review high --fix` for each batch of files either in parallel where batches are independent, or sequentially if shared code exists. Instruct each subagent not to constrain themselves to the batch boundaries if required to fix an issue.
3. As each subagent reports back, commit their findings with a conventional commit.
4. Once all subagents have reported back, provide a summary of the changes made in each commit.
