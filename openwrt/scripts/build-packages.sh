#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Cross-builds static CGO_ENABLED=0 release bundles AND buildroot-free .ipk packages
# for all mainstream OpenWrt / iStoreOS / ImmortalWrt / LEDE architectures.

set -eu

VERSION="${VERSION:-0.8.0}"
OUT_DIR="${OUT_DIR:-dist/release-${VERSION}}"
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildDate=${BUILD_DATE}"

mkdir -p "$OUT_DIR"

if command -v go >/dev/null 2>&1 && [ -f "cmd/po2lmo/main.go" ]; then
	go run ./cmd/po2lmo -po-dir openwrt/luci-app-opengfw/po -out-dir openwrt/luci-app-opengfw/root/usr/lib/lua/luci/i18n
fi

build_target() {
	local label="$1"
	local opkg_arch="$2"
	local goarch="$3"
	local goarm="$4"
	local gomips="$5"
	local stage="${OUT_DIR}/opengfw-for-openwrt-${VERSION}-${label}"

	echo "==> Building ${label} (opkg=${opkg_arch} GOARCH=${goarch} GOARM=${goarm} GOMIPS=${gomips})"
	mkdir -p "${stage}/openwrt"
	CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" GOMIPS="$gomips" \
		go build -trimpath -ldflags="$LDFLAGS" -o "${stage}/opengfwd" ./cmd/opengfwd

	sh openwrt/scripts/build-ipk.sh opengfw "${stage}/opengfwd" "$opkg_arch" "$OUT_DIR" "$VERSION"

	cp -r openwrt/opengfw openwrt/luci-app-opengfw openwrt/scripts "${stage}/openwrt/"
	cp LICENSE README.md README.en.md "${stage}/"
	tar -czf "${stage}.tar.gz" -C "$OUT_DIR" "$(basename "$stage")"
	rm -rf "$stage"
}

build_target "linux-amd64"   "x86_64"          "amd64"   ""  ""
build_target "linux-arm64"   "aarch64_generic" "arm64"   ""  ""
build_target "linux-armv7"   "arm_cortex-a7"   "arm"     "7" ""
build_target "linux-mipsle"  "mipsel_24kc"     "mipsle"  ""  "softfloat"
build_target "linux-mips"    "mips_24kc"       "mips"    ""  "softfloat"
build_target "linux-riscv64" "riscv64_riscv64" "riscv64" ""  ""

sh openwrt/scripts/build-ipk.sh luci "$OUT_DIR" "$VERSION"

(cd "$OUT_DIR" && sha256sum *.tar.gz *.ipk > SHA256SUMS)
echo "Release bundles and .ipk packages generated in ${OUT_DIR}"
