#!/usr/bin/env bash
# Uses the modules as somebody does who downloads them: from a module proxy, in directories
# outside the repository, without any replace directive.
#
#   tools/try-modules.sh [version]
#
# Dependencies come from the module cache of this computer, or else from GOPROXY.
set -euo pipefail
cd "$(dirname "$0")/.."
unset GITHUB_STEP_SUMMARY # see test.sh

version=${1:-v0.0.0-try}
root=$PWD
path=github.com/synt0x-lab/gohardenx
tmp=$(mktemp -d)
cleanup() {
	GOMODCACHE=$tmp/cache go clean -modcache || true
	rm -rf "$tmp"
}
trap cleanup EXIT

(cd tools && go run ./modproxy -root "$root" -version "$version" -out "$tmp/proxy")

GOPROXY="file://$tmp/proxy,file://$(go env GOMODCACHE)/cache/download,$(go env GOPROXY)"
export GOPROXY GOMODCACHE="$tmp/cache" GONOSUMDB="$path,$path/*" GOFLAGS=-mod=mod GOWORK=off

echo "== the application of the README, with the core"
mkdir -p "$tmp/start/testdata"
cp examples/start/{app,security_test,defences_test}.go "$tmp/start"
cp examples/start/testdata/permissions.json "$tmp/start/testdata"
cd "$tmp/start"
go mod init example.test/start
go get "$path@$version"
go test -count=1 ./...

for dir in "$root"/adapters/*/; do
	name=$(basename "$dir")
	echo "== $name"
	mkdir "$tmp/$name"
	cd "$tmp/$name"
	go mod init "example.test/$name"
	printf 'package use\n\nimport _ "%s/adapters/%s"\n' "$path" "$name" >use.go
	go get "$path/adapters/$name@$version"
	go vet ./...
	if grep -q "^$path " <<<"$(go list -m all)"; then
		echo "$name needs the core" >&2
		exit 1
	fi
done

# It keeps its name, because it uses internal packages of the samples.
echo "== the sample for chi, without replace"
cp -R "$root/examples/chi" "$tmp/sample"
cd "$tmp/sample"
go mod edit -dropreplace "$path" -dropreplace "$path/adapters/chiroute" \
	-require "$path@$version" -require "$path/adapters/chiroute@$version"
go mod tidy
go test -count=1 ./...
if grep -q replace go.mod; then
	echo "the sample still has a replace directive" >&2
	exit 1
fi
echo "every published module works without the repository"
