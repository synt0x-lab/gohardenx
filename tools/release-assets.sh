#!/usr/bin/env bash
# Collects the files of a release and their checksums. It signs and publishes nothing.
#
#   tools/release-assets.sh v0.1.0 dist
#
# It stops if an attack is not in attack/testdata/released.txt, or if the stored measurement
# was made with other source code.
set -euo pipefail
cd "$(dirname "$0")/.."

tag=${1:?tag}
out=${2:?directory}
name=gohardenx-${tag#v}
result=$(find measure/gobreakx/results -name 'gobreakx-*.json' -not -name '*-first.json' -not -name '*-second.json' | LC_ALL=C sort -V | tail -n 1)

missing=$(comm -23 <(jq -r '.attacks[].id' attack/attacks.json | LC_ALL=C sort) \
	<(grep -oE '^GHX-[A-Z]+-[0-9]+' attack/testdata/released.txt | LC_ALL=C sort))
if [[ -n $missing ]]; then
	echo "release-assets: not in attack/testdata/released.txt:" "${missing//$'\n'/ }" >&2
	exit 1
fi
go test -count=1 ./measure/gobreakx -run '^TestMeasuredSource$' -current

rm -rf "$out"
mkdir -p "$out"
git archive --format=tar.gz --prefix="$name/" -o "$out/$name-source.tar.gz" HEAD
cp attack/attacks.json "$out/$name-attacks.json"
cp "$result" "$out/$name-measured-$(basename "$result")"
cp measure/gobreakx/expected.json "$out/$name-measured-expected.json"
(cd "$out" && LC_ALL=C sha256sum -- * >../SHA256SUMS.tmp && mv ../SHA256SUMS.tmp SHA256SUMS && cat SHA256SUMS)
