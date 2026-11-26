#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Cross-builds static CGO_ENABLED=0 release bundles for all mainstream OpenWrt targets.

set -eu

VERSION="${VERSION:-0.3.0}"
OUT_DIR="${OUT_DIR:-dist/release-${VERSION}}"
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildDate=${BUILD_DATE}"

mkdir -p "$OUT_DIR"

build_target() {
	local label="$1"
	local goarch="$2"
	local goarm="$3"
	local gomips="$4"
	local stage="${OUT_DIR}/opengfw-for-openwrt-${VERSION}-${label}"

	echo "==> Building ${label} (GOARCH=${goarch} GOARM=${goarm} GOMIPS=${gomips})"
	mkdir -p "${stage}/openwrt"
	CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" GOMIPS="$gomips" \
		go build -trimpath -ldflags="$LDFLAGS" -o "${stage}/opengfwd" ./cmd/opengfwd

	cp -r openwrt/opengfw openwrt/luci-app-opengfw openwrt/scripts "${stage}/openwrt/"
	cp LICENSE README.md "${stage}/"
	tar -czf "${stage}.tar.gz" -C "$OUT_DIR" "$(basename "$stage")"
	rm -rf "$stage"
}

build_target "linux-amd64"  "amd64"  ""  ""
build_target "linux-arm64"  "arm64"  ""  ""
build_target "linux-armv7"  "arm"    "7" ""
build_target "linux-mipsle" "mipsle" ""  "softfloat"
build_target "linux-mips"   "mips"   ""  "softfloat"

(cd "$OUT_DIR" && sha256sum *.tar.gz > SHA256SUMS)
echo "Release bundles generated in ${OUT_DIR}"
