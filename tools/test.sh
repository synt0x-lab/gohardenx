#!/usr/bin/env bash
# Runs the tests of one module, or of all, with the race detector and in random order. A slow
# computer needs more than the ten minutes that go test allows a package.
#
#   tools/test.sh [directory]
set -euo pipefail
cd "$(dirname "$0")/.."
# Many of these tests start runs of gohardenx that are meant to fail. Those must not get into the
# summary of a GitHub Actions run. A workflow cannot take the variable away with "env".
unset GITHUB_STEP_SUMMARY

if [[ $# -eq 0 ]]; then
	dirs=$(tools/modules.sh)
	for d in $dirs; do "$0" "$d"; done
	exit
fi
echo "== $1"
cd "$1"
go test -race -shuffle=on -count=1 -timeout=20m ./...
