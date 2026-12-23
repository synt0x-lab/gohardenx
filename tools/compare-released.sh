#!/usr/bin/env bash
# The ID of a released attack never changes its meaning and never disappears. This compares
# attack/testdata/released.txt with that of the last release.
#
#   tools/compare-released.sh [tag]    without a tag: the last one before HEAD
set -euo pipefail
cd "$(dirname "$0")/.."

last=${1:-$(git describe --tags --abbrev=0 --match 'v[0-9]*' HEAD^ 2>/dev/null || true)}
if [[ -z $last ]]; then
	echo "no release before this one, so there is nothing to compare"
	exit
fi
old=$(mktemp)
trap 'rm -f "$old"' EXIT
git show "$last:attack/testdata/released.txt" >"$old"
echo "compared with $last"
go test -count=1 ./attack -run TestReleasedIDs -released-before "$old"
