#!/usr/bin/env bash
# Runs the tests of one module, or of all, with the race detector and in random order.
#
#   tools/test.sh [directory]
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -eq 0 ]]; then
	dirs=$(tools/modules.sh)
	for d in $dirs; do "$0" "$d"; done
	exit
fi
echo "== $1"
cd "$1"
go test -race -shuffle=on -count=1 ./...
