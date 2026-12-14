#!/usr/bin/env bash
# Runs one CI step, or several, exactly as GitHub Actions runs it.
#
#   scripts/ci.sh check test-race dist
#
# test-race needs a C compiler for cgo, for example CC="zig cc".
set -euo pipefail
cd "$(dirname "$0")/.."

GO=${GO:-go}
MODULE=github.com/nyanp/mcp-stdio-http-bridge
TOOLS=$PWD/.tools
DIST=dist
EXE=$DIST/mcp-bridge.exe
ALLOWED_LICENSES=Apache-2.0,BSD-2-Clause,BSD-3-Clause,ISC,MIT

declare -A TOOL_PKGS=(
	[staticcheck]=honnef.co/go/tools/cmd/staticcheck@v0.8.2
	[govulncheck]=golang.org/x/vuln/cmd/govulncheck@v1.11.0
	[go-licenses]=github.com/google/go-licenses/v2@v2.0.1
	[cyclonedx-gomod]=github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0
)

tool() {
	local bin=$TOOLS/$1
	[[ -x $bin || -x $bin.exe ]] || GOOS= GOARCH= GOBIN=$TOOLS "$GO" install "${TOOL_PKGS[$1]}" >&2
	[[ -x $bin.exe ]] && bin=$bin.exe
	echo "$bin"
}

quiet() { grep -vE '^ *(=== (RUN|PAUSE|CONT)|--- PASS)'; }

windows() { CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$@"; }

bridge_version() {
	local v=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
	[[ $v =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && v=${v#v}
	echo "$v"
}

build_exe() {
	local version date
	version=$(bridge_version)
	date=${BUILD_DATE:-$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)}
	mkdir -p "$(dirname "$1")"
	windows "$GO" build -trimpath -buildvcs=true \
		-ldflags "-s -w -X $MODULE/internal/app.version=$version -X $MODULE/internal/app.buildDate=$date" \
		-o "$1" ./cmd/mcp-bridge
}

step() {
	echo "::group::$1" 2>/dev/null || true
	case $1 in
	fmt-check)
		out=$(gofmt -l .)
		[[ -z $out ]] || { echo "gofmt needed:"; echo "$out"; return 1; } ;;
	tidy-check) "$GO" mod tidy -diff ;;
	vet) "$GO" vet ./... ;;
	dll-check)
		out=$(grep -rnE --include='*.go' --exclude-dir=.tools 'NewLazyDLL\(|(syscall|windows)\.(Must)?LoadDLL|LoadLibrary\(' . || true)
		[[ -z $out ]] || { echo "load DLLs from System32 only, with windows.NewLazySystemDLL:"; echo "$out"; return 1; } ;;
	staticcheck) "$(tool staticcheck)" ./... ;;
	test) "$GO" test -v -count=1 -shuffle=on ./... | quiet ;;
	test-race) CGO_ENABLED=1 "$GO" test -v -race -count=1 -shuffle=on ./... | quiet ;;
	build) build_exe "$EXE" ;;
	repro)
		build_exe "$EXE"
		build_exe "$DIST/repro/mcp-bridge.exe"
		a=$(sha256sum "$EXE" | cut -d' ' -f1)
		b=$(sha256sum "$DIST/repro/mcp-bridge.exe" | cut -d' ' -f1)
		rm -rf "$DIST/repro"
		echo "build 1: $a"
		echo "build 2: $b"
		[[ $a == "$b" ]] || { echo "the two builds differ"; return 1; } ;;
	vulncheck) "$(tool govulncheck)" ./... ;;
	vulncheck-binary)
		[[ -f $EXE ]] || build_exe "$EXE"
		"$(tool govulncheck)" -mode=binary "$EXE" ;;
	licenses)
		lic=$(tool go-licenses)
		GOOS=windows GOARCH=amd64 "$lic" check ./cmd/mcp-bridge --ignore "$MODULE" --allowed_licenses="$ALLOWED_LICENSES"
		GOOS=windows GOARCH=amd64 "$lic" report ./cmd/mcp-bridge --ignore "$MODULE" 2>/dev/null ;;
	sbom)
		mkdir -p "$DIST"
		GOOS=windows GOARCH=amd64 "$(tool cyclonedx-gomod)" app -main cmd/mcp-bridge -licenses -json -output "$DIST/mcp-bridge.cdx.json" . ;;
	notices)
		lic=$(tool go-licenses)
		mkdir -p "$DIST"
		GOOS=windows GOARCH=amd64 "$lic" report ./cmd/mcp-bridge --ignore "$MODULE" > "$DIST/THIRD_PARTY_LICENSES.csv" 2>/dev/null
		GOOS=windows GOARCH=amd64 "$lic" save ./cmd/mcp-bridge --ignore "$MODULE" --force --save_path "$DIST/third_party" 2>/dev/null
		mkdir -p "$DIST/third_party/go"
		cp "$("$GO" env GOROOT)/LICENSE" "$DIST/third_party/go/LICENSE" ;;
	zip)
		rm -f "$DIST"/mcp-bridge-*-windows-amd64.zip
		files=("$EXE" "$DIST/THIRD_PARTY_LICENSES.csv" "$DIST/third_party")
		if [[ -f LICENSE ]]; then files+=(LICENSE); fi
		python3 -m zipfile -c "$DIST/mcp-bridge-$(bridge_version)-windows-amd64.zip" "${files[@]}" ;;
	checksums)
		(cd "$DIST" && sha256sum mcp-bridge.exe mcp-bridge-*-windows-amd64.zip mcp-bridge.cdx.json THIRD_PARTY_LICENSES.csv > SHA256SUMS && cat SHA256SUMS) ;;
	check) for s in fmt-check tidy-check vet dll-check staticcheck vulncheck licenses; do step "$s"; done ;;
	dist) for s in repro vulncheck-binary sbom notices zip checksums; do step "$s"; done ;;
	ci) for s in check test-race dist; do step "$s"; done ;;
	*) echo "unknown step $1" >&2; return 2 ;;
	esac
	echo "::endgroup::" 2>/dev/null || true
}

[[ $# -gt 0 ]] || set -- ci
for s in "$@"; do step "$s"; done
