#!/usr/bin/env bash
# Checks a release tag and prints its notes from CHANGELOG.md.
#
#   tools/release-notes.sh v0.1.0 > notes.md
#
# A release needs "## [X.Y.Z] - YYYY-MM-DD". For a pre-release such as v0.1.0-rc.1, the
# section of v0.1.0 is taken, and its date may still be "unreleased".
set -euo pipefail

tag=${1:?tag}
changelog=${2:-$(dirname "$0")/../CHANGELOG.md}
number='(0|[1-9][0-9]*)'
if [[ ! $tag =~ ^v($number\.$number\.$number)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
	echo "release-notes: $tag is not vX.Y.Z or vX.Y.Z-<pre-release>" >&2
	exit 1
fi
version=${BASH_REMATCH[1]}
date='[0-9]{4}-[0-9]{2}-[0-9]{2}'
if [[ $tag == *-* ]]; then
	date="($date|unreleased)"
fi
heading=$(grep -E "^## \[${version//./\\.}\] - $date\$" "$changelog" || true)
if [[ -z $heading ]]; then
	echo "release-notes: $changelog has no '## [$version] - YYYY-MM-DD'" >&2
	exit 1
fi
if [[ ${heading##* - } != unreleased ]] && ! date -d "${heading##* - }" +%F >/dev/null 2>&1; then
	echo "release-notes: bad date in '$heading'" >&2
	exit 1
fi
notes=$(awk -v h="$heading" '$0 == h { on = 1; next } on && /^## / { exit } on { print }' "$changelog" | sed '/./,$!d')
if [[ -z ${notes//[[:space:]]/} ]]; then
	echo "release-notes: the section '$heading' is empty" >&2
	exit 1
fi
printf '%s\n' "$notes"
