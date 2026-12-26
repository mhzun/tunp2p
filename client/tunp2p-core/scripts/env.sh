#!/usr/bin/env bash
# Local build environment for tunp2p-core.
#
# The Go toolchain lives inside the project (tools/go) so nothing is written to
# the registry or to machine-wide environment variables. GOPATH stays at the
# default ~/go so the already-populated module cache is reused instead of
# duplicating a few hundred MB over a slow link.
set -euo pipefail

find_tools_root() {
	local dir
	dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	while [ "$dir" != "/" ]; do
		if [ -x "$dir/tools/go/bin/go.exe" ] || [ -x "$dir/tools/go/bin/go" ]; then
			echo "$dir"
			return 0
		fi
		dir="$(dirname "$dir")"
	done
	return 1
}

ROOT="$(find_tools_root)"

export GOROOT="$ROOT/tools/go"
export PATH="$GOROOT/bin:$PATH"

# China-reachable module proxies, with the official one kept as a fallback.
export GOPROXY="${GOPROXY:-https://goproxy.cn,https://goproxy.io,https://proxy.golang.org,direct}"
# GOSUMDB stays at its default (sum.golang.org): when GOPROXY points at a proxy
# that serves /sumdb, Go fetches checksum tiles through that proxy instead of
# dialing the sumdb host directly -- which is unreachable from this network.
export GOTOOLCHAIN=local
export CGO_ENABLED=0
export GOOS="${GOOS:-windows}"
export GOARCH="${GOARCH:-amd64}"
