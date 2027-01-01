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
# The last measurement, and what the attacks that were new in v0.2, in v0.3 and in v0.9 found then.
result=$(find measure/gobreakx/results -name 'gobreakx-*.json' | grep -E '/gobreakx-[0-9.]+\.json$' | LC_ALL=C sort -V | tail -n 1)
newer=${result%.json}-v0.2.json
newest=${result%.json}-v0.3.json
ninth=${result%.json}-v0.9.json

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
cp "$newer" "$out/$name-measured-$(basename "$newer")"
cp "$newest" "$out/$name-measured-$(basename "$newest")"
cp "$ninth" "$out/$name-measured-$(basename "$ninth")"
cp measure/gobreakx/expected.json "$out/$name-measured-expected.json"
cp measure/gobreakx/expected-0.2.json "$out/$name-measured-expected-0.2.json"
cp measure/gobreakx/expected-0.3.json "$out/$name-measured-expected-0.3.json"
cp measure/gobreakx/expected-0.7.json "$out/$name-measured-expected-0.7.json"
cp measure/gobreakx/expected-0.8.json "$out/$name-measured-expected-0.8.json"
cp measure/gobreakx/expected-0.9.json "$out/$name-measured-expected-0.9.json"
(cd "$out" && LC_ALL=C sha256sum -- * >../SHA256SUMS.tmp && mv ../SHA256SUMS.tmp SHA256SUMS && cat SHA256SUMS)
