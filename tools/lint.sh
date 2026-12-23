#!/usr/bin/env bash
# Checks the form and the dependencies of one module, or of all: gofmt, go vet, go mod verify,
# go mod tidy and golangci-lint. It changes nothing.
#
#   tools/lint.sh [directory]
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -eq 0 ]]; then
	dirs=$(tools/modules.sh)
	for d in $dirs; do "$0" "$d"; done
	exit
fi
echo "== $1"
cd "$1"
files=$(gofmt -l .)
if [[ -n $files ]]; then
	echo "gofmt would change:" "$files" >&2
	exit 1
fi
go vet ./...
go mod verify
go mod tidy -diff
golangci-lint run ./...
if [[ $1 == . ]]; then # the measurement has a build tag
	go vet -tags measure ./measure/...
	golangci-lint run --build-tags measure ./measure/...
fi
