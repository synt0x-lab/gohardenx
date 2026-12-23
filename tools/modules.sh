#!/usr/bin/env bash
# Prints the directory of every module of the repository, so that a new one cannot be left
# out of the checks.
#
#   tools/modules.sh           one per line
#   tools/modules.sh --json    as a JSON list, for a workflow
set -euo pipefail
cd "$(dirname "$0")/.."

dirs=$(find . -name go.mod -not -path './.git/*' -not -path '*/testdata/*' -printf '%h\n' | sed 's|^\./||' | LC_ALL=C sort)
if [[ $(wc -l <<<"$dirs") -lt 2 ]]; then
	echo "modules: only found '$dirs'" >&2
	exit 1
fi
if [[ ${1:-} == --json ]]; then
	jq -Rnc '[inputs]' <<<"$dirs"
else
	printf '%s\n' "$dirs"
fi
