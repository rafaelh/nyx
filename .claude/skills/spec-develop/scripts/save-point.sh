#!/usr/bin/env bash
# Save the whole working tree (tracked, changed and untracked files, but not ignored ones) as a
# commit under refs/spec/<spec name>/<label>, without touching HEAD, the branch or the index.
#
#   save-point.sh <spec file> <label>    save the tree and print the ref and its commit
#   save-point.sh <spec file> --drop     delete every save point for the spec
#
# <spec name> is the spec file's name without .md, so a save point survives the file's move to
# docs/specs/done. Compare with `git diff <ref>` after `git add -N .`, so new files don't show as
# deleted; restore one file with `git restore --source=<ref> --worktree -- <file>`.
set -euo pipefail

if [[ $# -ne 2 ]]; then
	echo "usage: $0 <spec file> <label>|--drop" >&2
	exit 2
fi

prefix="refs/spec/$(basename "$1" .md)"
label=$2

if [[ $label == --drop ]]; then
	git for-each-ref --format='%(refname)' "$prefix/" | while read -r ref; do
		git update-ref -d "$ref"
	done
	exit 0
fi

git check-ref-format "$prefix/$label" || {
	echo "invalid label: $label" >&2
	exit 2
}

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GIT_INDEX_FILE="$dir/index"

cd "$(git rev-parse --show-toplevel)"
git read-tree HEAD
git add -A
commit=$(git commit-tree "$(git write-tree)" -p HEAD -m "spec save point: $label")
git update-ref "$prefix/$label" "$commit"
echo "$prefix/$label $commit"
