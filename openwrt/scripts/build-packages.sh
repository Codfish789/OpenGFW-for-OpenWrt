#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Cross-builds static CGO_ENABLED=0 release bundles AND buildroot-free .ipk packages
# for all mainstream OpenWrt / iStoreOS / ImmortalWrt / LEDE architectures.

set -eu

VERSION="${VERSION:-0.8.0}"
VERSION="${VERSION#v}"
case "$VERSION" in
	""|*[!0-9A-Za-z._-]*)
		echo "ERROR: unsafe VERSION '${VERSION}'" >&2
		exit 1
		;;
esac
if ! printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$'; then
	echo "ERROR: invalid semver VERSION '${VERSION}' (expected e.g. 0.8.0 or 0.8.0-rc1)" >&2
	exit 1
fi
OUT_DIR="${OUT_DIR:-dist/release}"
GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LDFLAGS="-s -w -X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildDate=${BUILD_DATE}"

mkdir -p "$OUT_DIR"

if [ "${REBUILD_I18N:-0}" = "1" ] && command -v go >/dev/null 2>&1 && [ -f "cmd/po2lmo/main.go" ]; then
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

	if [ "${REQUIRE_VULNCHECK:-0}" = "1" ]; then
		echo "==> Running govulncheck -mode=binary on ${stage}/opengfwd"
		govulncheck -mode=binary "${stage}/opengfwd"
	elif command -v govulncheck >/dev/null 2>&1; then
		echo "==> Running govulncheck -mode=binary on ${stage}/opengfwd"
		govulncheck -mode=binary "${stage}/opengfwd"
	fi

	sh openwrt/scripts/build-ipk.sh opengfw "${stage}/opengfwd" "$opkg_arch" "$OUT_DIR" "$VERSION"

	cp -r openwrt/opengfw openwrt/opengfw-ml openwrt/luci-app-opengfw openwrt/scripts "${stage}/openwrt/"
	cp LICENSE README.md README.zh-CN.md README.zh-TW.md README.ja.md "${stage}/"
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

if [ -n "${OPENGFW_ML_BIN_ARM64:-}" ] && [ -f "$OPENGFW_ML_BIN_ARM64" ]; then
	sh openwrt/scripts/build-ipk.sh opengfw-ml "$OPENGFW_ML_BIN_ARM64" "aarch64_generic" "$OUT_DIR" "$VERSION"
fi
if [ -n "${OPENGFW_ML_BIN_AMD64:-}" ] && [ -f "$OPENGFW_ML_BIN_AMD64" ]; then
	sh openwrt/scripts/build-ipk.sh opengfw-ml "$OPENGFW_ML_BIN_AMD64" "x86_64" "$OUT_DIR" "$VERSION"
fi

(cd "$OUT_DIR" && sha256sum *.tar.gz *.ipk > SHA256SUMS)
echo "Release bundles and .ipk packages generated in ${OUT_DIR}"
