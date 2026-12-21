#!/bin/sh
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Buildroot-free OpenWrt / iStoreOS / ImmortalWrt / LEDE .ipk package builder.
# Produces opkg-compliant gzipped-tar .ipk archives using standard POSIX tar/gzip.
#
# Usage:
#   sh openwrt/scripts/build-ipk.sh opengfw <binary_path> <opkg_arch> <out_dir> [version]
#   sh openwrt/scripts/build-ipk.sh luci <out_dir> [version]

set -eu

MODE="${1:-}"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
WORK_TMP=""
trap 'if [ -n "${WORK_TMP:-}" ]; then rm -rf "$WORK_TMP"; fi' EXIT

TAR_OWNER_FLAGS=""
if tar --help 2>&1 | grep -q -- '--numeric-owner'; then
	TAR_OWNER_FLAGS="--numeric-owner"
fi
if tar --help 2>&1 | grep -q -- '--owner=' && tar --help 2>&1 | grep -q -- '--group='; then
	TAR_OWNER_FLAGS="${TAR_OWNER_FLAGS} --owner=0 --group=0"
fi

validate_version() {
	local v="$1"
	if ! printf '%s' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)*$'; then
		echo "error: invalid package version: '$v'" >&2
		exit 1
	fi
}

calc_installed_size() {
	local dir="$1"
	if du -sb "$dir" >/dev/null 2>&1; then
		du -sb "$dir" | awk '{print $1}'
	else
		find "$dir" -type f -exec wc -c {} + 2>/dev/null | awk 'END { print ($1 + 0) }'
	fi
}

pack_tar_gz() {
	local src_dir="$1"
	local out_file="$2"
	# shellcheck disable=SC2086
	(cd "$src_dir" && tar $TAR_OWNER_FLAGS -czf "$out_file" .)
}

assemble_ipk() {
	local ctrl_dir="$1"
	local data_dir="$2"
	local out_ipk="$3"
	local work="$4"

	printf '2.0\n' > "${work}/debian-binary"
	pack_tar_gz "$ctrl_dir" "${work}/control.tar.gz"
	pack_tar_gz "$data_dir" "${work}/data.tar.gz"

	# shellcheck disable=SC2086
	(cd "$work" && tar $TAR_OWNER_FLAGS -czf "$out_ipk" ./debian-binary ./control.tar.gz ./data.tar.gz)
}

build_opengfw_ipk() {
	local bin_path="$1"
	local arch="$2"
	local out_dir="$3"
	local raw_ver="${4:-0.8.0}"
	local ver="${raw_ver#v}"
	validate_version "$ver"

	[ -f "$bin_path" ] || { echo "error: binary not found: $bin_path" >&2; exit 1; }
	mkdir -p "$out_dir"
	local abs_out
	abs_out="$(CDPATH= cd -- "$out_dir" && pwd)"

	WORK_TMP="$(mktemp -d)"
	local tmp="$WORK_TMP"

	local data="${tmp}/data"
	local ctrl="${tmp}/control"
	local pkg="${tmp}/pkg"
	mkdir -p "$data/usr/bin" "$data/etc/config" "$data/etc/init.d" \
		"$data/etc/hotplug.d/iface" "$data/etc/hotplug.d/firewall" \
		"$data/usr/libexec/opengfw" "$data/etc/opengfw" \
		"$data/usr/share/doc/opengfw" \
		"$ctrl" "$pkg"

	cp "$bin_path" "${data}/usr/bin/opengfwd"
	chmod 0755 "${data}/usr/bin/opengfwd"

	cp "${REPO_ROOT}/openwrt/opengfw/files/opengfw.config" "${data}/etc/config/opengfw"
	chmod 0600 "${data}/etc/config/opengfw"

	cp "${REPO_ROOT}/openwrt/opengfw/files/opengfw.init" "${data}/etc/init.d/opengfw"
	chmod 0755 "${data}/etc/init.d/opengfw"

	cp "${REPO_ROOT}/openwrt/opengfw/files/opengfw.hotplug" "${data}/etc/hotplug.d/iface/99-opengfw"
	chmod 0644 "${data}/etc/hotplug.d/iface/99-opengfw"

	cp "${REPO_ROOT}/openwrt/opengfw/files/opengfw.fw-hotplug" "${data}/etc/hotplug.d/firewall/99-opengfw"
	chmod 0644 "${data}/etc/hotplug.d/firewall/99-opengfw"

	cp "${REPO_ROOT}/openwrt/opengfw/files/opengfw-fw.sh" "${data}/usr/libexec/opengfw/fw-helper.sh"
	chmod 0755 "${data}/usr/libexec/opengfw/fw-helper.sh"

	cp "${REPO_ROOT}/openwrt/opengfw/files/custom-rules.yaml" "${data}/etc/opengfw/custom-rules.yaml"
	chmod 0644 "${data}/etc/opengfw/custom-rules.yaml"

	cp "${REPO_ROOT}/openwrt/opengfw/files/whitelist.txt" "${data}/etc/opengfw/whitelist.txt"
	chmod 0644 "${data}/etc/opengfw/whitelist.txt"

	cp "${REPO_ROOT}/openwrt/opengfw/files/blacklist.txt" "${data}/etc/opengfw/blacklist.txt"
	chmod 0644 "${data}/etc/opengfw/blacklist.txt"

	if [ -f "${REPO_ROOT}/LICENSE" ]; then
		cp "${REPO_ROOT}/LICENSE" "${data}/usr/share/doc/opengfw/LICENSE"
		chmod 0644 "${data}/usr/share/doc/opengfw/LICENSE"
	fi

	local installed_size
	installed_size="$(calc_installed_size "$data")"

	cat > "${ctrl}/control" <<EOF
Package: opengfw
Version: ${ver}-1
Depends: libc, ip-full, ca-bundle
Section: net
Architecture: ${arch}
Installed-Size: ${installed_size}
Maintainer: Codfish789 <codfish@codfish.top>
License: LicenseRef-MITNC-1.0
Source: https://github.com/Codfish789/OpenGFW-for-OpenWrt
Description: Enterprise DPI and Multi-WAN Policy-Based Routing firewall for OpenWrt, iStoreOS, ImmortalWrt, and LEDE (supports inline NFQUEUE and zero-kmod AF_PACKET+nftables fallback).
EOF

	cat > "${ctrl}/conffiles" <<'EOF'
/etc/config/opengfw
/etc/opengfw/custom-rules.yaml
/etc/opengfw/whitelist.txt
/etc/opengfw/blacklist.txt
/etc/opengfw/webhook.url
/etc/opengfw/webhook.secret
/etc/opengfw/ml_local_benign.list
EOF

	cat > "${ctrl}/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 0600 /etc/config/opengfw 2>/dev/null || true
chmod 0755 /usr/bin/opengfwd /etc/init.d/opengfw /usr/libexec/opengfw/fw-helper.sh 2>/dev/null || true
for mod in nfnetlink nfnetlink_queue nft_queue xt_NFQUEUE nf_conntrack nf_conntrack_netlink nft_connmark xt_connmark; do
	modprobe "$mod" 2>/dev/null || true
done
/etc/init.d/opengfw enable 2>/dev/null || true
exit 0
EOF
	chmod 0755 "${ctrl}/postinst"

	cat > "${ctrl}/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/opengfw stop 2>/dev/null || true
exit 0
EOF
	chmod 0755 "${ctrl}/prerm"

	local out_ipk="${abs_out}/opengfw_${ver}-1_${arch}.ipk"
	assemble_ipk "$ctrl" "$data" "$out_ipk" "$pkg"
	echo "Built ${out_ipk}"
}

build_luci_ipk() {
	local out_dir="$1"
	local raw_ver="${2:-0.8.0}"
	local ver="${raw_ver#v}"
	validate_version "$ver"

	mkdir -p "$out_dir"
	local abs_out
	abs_out="$(CDPATH= cd -- "$out_dir" && pwd)"

	WORK_TMP="$(mktemp -d)"
	local tmp="$WORK_TMP"

	local data="${tmp}/data"
	local ctrl="${tmp}/control"
	local pkg="${tmp}/pkg"
	mkdir -p "$data/www/luci-static/resources/view/opengfw" \
		"$data/usr/libexec/rpcd" \
		"$data/usr/share/luci/menu.d" \
		"$data/usr/share/rpcd/acl.d" \
		"$data/usr/share/istore/apps" \
		"$data/usr/share/doc/luci-app-opengfw" \
		"$ctrl" "$pkg"

	cp "${REPO_ROOT}/openwrt/luci-app-opengfw/htdocs/luci-static/resources/view/opengfw/"*.js \
		"${data}/www/luci-static/resources/view/opengfw/"
	chmod 0644 "${data}/www/luci-static/resources/view/opengfw/"*.js

	cp "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/libexec/rpcd/opengfw" \
		"${data}/usr/libexec/rpcd/opengfw"
	chmod 0755 "${data}/usr/libexec/rpcd/opengfw"

	cp "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/luci/menu.d/luci-app-opengfw.json" \
		"${data}/usr/share/luci/menu.d/luci-app-opengfw.json"
	chmod 0644 "${data}/usr/share/luci/menu.d/luci-app-opengfw.json"

	cp "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/rpcd/acl.d/luci-app-opengfw.json" \
		"${data}/usr/share/rpcd/acl.d/luci-app-opengfw.json"
	chmod 0644 "${data}/usr/share/rpcd/acl.d/luci-app-opengfw.json"

	if [ -f "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/istore/apps/opengfw.json" ]; then
		cp "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/share/istore/apps/opengfw.json" \
			"${data}/usr/share/istore/apps/opengfw.json"
		chmod 0644 "${data}/usr/share/istore/apps/opengfw.json"
	fi

	mkdir -p "${data}/usr/lib/lua/luci/i18n"
	lmo_built=0
	if command -v go >/dev/null 2>&1 && [ -f "${REPO_ROOT}/cmd/po2lmo/main.go" ]; then
		if (cd "${REPO_ROOT}" && go run ./cmd/po2lmo -po-dir "${REPO_ROOT}/openwrt/luci-app-opengfw/po" -out-dir "${data}/usr/lib/lua/luci/i18n") >/dev/null 2>&1; then
			lmo_built=1
		fi
	fi
	if [ "$lmo_built" -eq 0 ] && [ -d "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/lib/lua/luci/i18n" ]; then
		if cp "${REPO_ROOT}/openwrt/luci-app-opengfw/root/usr/lib/lua/luci/i18n/"*.lmo "${data}/usr/lib/lua/luci/i18n/" 2>/dev/null; then
			lmo_built=1
		fi
	fi
	if [ "$lmo_built" -eq 0 ] && command -v po2lmo >/dev/null 2>&1; then
		for pair in "zh_Hans:zh-cn" "zh_Hant:zh-tw" "ja:ja"; do
			po_lang="${pair%%:*}"
			lmo_lang="${pair#*:}"
			if [ -f "${REPO_ROOT}/openwrt/luci-app-opengfw/po/${po_lang}/opengfw.po" ]; then
				if po2lmo "${REPO_ROOT}/openwrt/luci-app-opengfw/po/${po_lang}/opengfw.po" \
					"${data}/usr/lib/lua/luci/i18n/opengfw.${lmo_lang}.lmo" 2>/dev/null; then
					lmo_built=1
				fi
			fi
		done
	fi
	if [ "$lmo_built" -eq 0 ]; then
		echo "error: failed to compile or copy LuCI .lmo translations" >&2
		exit 1
	fi

	if [ -f "${REPO_ROOT}/LICENSE" ]; then
		cp "${REPO_ROOT}/LICENSE" "${data}/usr/share/doc/luci-app-opengfw/LICENSE"
		chmod 0644 "${data}/usr/share/doc/luci-app-opengfw/LICENSE"
	fi

	local installed_size
	installed_size="$(calc_installed_size "$data")"

	cat > "${ctrl}/control" <<EOF
Package: luci-app-opengfw
Version: ${ver}-1
Depends: luci-base, opengfw
Section: luci
Architecture: all
Installed-Size: ${installed_size}
Maintainer: Codfish789 <codfish@codfish.top>
License: LicenseRef-MITNC-1.0
Source: https://github.com/Codfish789/OpenGFW-for-OpenWrt
Description: Modern LuCI web interface for OpenGFW-for-OpenWrt (Shields, Multi-WAN PBR, Rules, Live Audit).
EOF

	cat > "${ctrl}/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 0755 /usr/libexec/rpcd/opengfw 2>/dev/null || true
touch /lib/apk/db/installed 2>/dev/null || touch /usr/lib/opkg/status 2>/dev/null || true
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true
/etc/init.d/rpcd reload 2>/dev/null || /etc/init.d/rpcd restart 2>/dev/null || true
exit 0
EOF
	chmod 0755 "${ctrl}/postinst"

	cat > "${ctrl}/postrm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache* 2>/dev/null || true
/etc/init.d/rpcd reload 2>/dev/null || /etc/init.d/rpcd restart 2>/dev/null || true
exit 0
EOF
	chmod 0755 "${ctrl}/postrm"

	local out_ipk="${abs_out}/luci-app-opengfw_${ver}-1_all.ipk"
	assemble_ipk "$ctrl" "$data" "$out_ipk" "$pkg"
	echo "Built ${out_ipk}"
}

build_opengfw_ml_ipk() {
	local bin_path="$1"
	local arch="$2"
	local out_dir="$3"
	local raw_ver="${4:-0.8.0}"
	local ver="${raw_ver#v}"
	validate_version "$ver"

	[ -f "$bin_path" ] || { echo "error: opengfw-ml binary not found: $bin_path" >&2; exit 1; }
	mkdir -p "$out_dir"
	local abs_out
	abs_out="$(CDPATH= cd -- "$out_dir" && pwd)"

	WORK_TMP="$(mktemp -d)"
	local tmp="$WORK_TMP"

	local data="${tmp}/data"
	local ctrl="${tmp}/control"
	local pkg="${tmp}/pkg"
	mkdir -p "$data/usr/bin" "$data/etc/init.d" "$data/etc/opengfw/models" \
		"$data/usr/share/doc/opengfw-ml" "$ctrl" "$pkg"

	cp "$bin_path" "${data}/usr/bin/opengfw-ml"
	chmod 0755 "${data}/usr/bin/opengfw-ml"

	cp "${REPO_ROOT}/openwrt/opengfw-ml/files/opengfw-ml.init" "${data}/etc/init.d/opengfw-ml"
	chmod 0755 "${data}/etc/init.d/opengfw-ml"

	if [ -n "${OPENGFW_ML_BUNDLE:-}" ] && [ -f "$OPENGFW_ML_BUNDLE" ]; then
		cp "$OPENGFW_ML_BUNDLE" "${data}/etc/opengfw/models/opengfw_model.ogml2"
		chmod 0644 "${data}/etc/opengfw/models/opengfw_model.ogml2"
	fi
	if [ -n "${OPENGFW_ML_PUBKEY:-}" ] && [ -f "$OPENGFW_ML_PUBKEY" ]; then
		cp "$OPENGFW_ML_PUBKEY" "${data}/etc/opengfw/models/opengfw_ml_pub.pem"
		chmod 0644 "${data}/etc/opengfw/models/opengfw_ml_pub.pem"
	fi

	if [ -f "${REPO_ROOT}/LICENSE" ]; then
		cp "${REPO_ROOT}/LICENSE" "${data}/usr/share/doc/opengfw-ml/LICENSE"
		chmod 0644 "${data}/usr/share/doc/opengfw-ml/LICENSE"
	fi

	local installed_size
	installed_size="$(calc_installed_size "$data")"

	cat > "${ctrl}/control" <<EOF
Package: opengfw-ml
Version: ${ver}-1
Depends: libc, libstdcpp, libpthread, opengfw
Section: net
Architecture: ${arch}
Installed-Size: ${installed_size}
Maintainer: Codfish789 <codfish@codfish.top>
License: LicenseRef-MITNC-1.0
Source: https://github.com/Codfish789/OpenGFW-for-OpenWrt
Description: Decoupled C++20 ML encrypted traffic recognition sidecar for OpenGFW (Ed25519 verified .ogml2 M1 LightGBM + M2 ONNX Runtime).
EOF

	cat > "${ctrl}/conffiles" <<'EOF'
/etc/opengfw/models/opengfw_model.ogml2
/etc/opengfw/models/opengfw_ml_pub.pem
EOF

	cat > "${ctrl}/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 0755 /usr/bin/opengfw-ml /etc/init.d/opengfw-ml 2>/dev/null || true
/etc/init.d/opengfw-ml enable 2>/dev/null || true
exit 0
EOF
	chmod 0755 "${ctrl}/postinst"

	cat > "${ctrl}/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/opengfw-ml stop 2>/dev/null || true
exit 0
EOF
	chmod 0755 "${ctrl}/prerm"

	local out_ipk="${abs_out}/opengfw-ml_${ver}-1_${arch}.ipk"
	assemble_ipk "$ctrl" "$data" "$out_ipk" "$pkg"
	echo "Built ${out_ipk}"
}

case "$MODE" in
	opengfw)
		[ $# -ge 4 ] || { echo "usage: $0 opengfw <binary> <opkg_arch> <out_dir> [version]" >&2; exit 2; }
		VER="${5:-0.8.0}"
		build_opengfw_ipk "$2" "$3" "$4" "${VER#v}"
		;;
	opengfw-ml)
		[ $# -ge 4 ] || { echo "usage: $0 opengfw-ml <binary> <opkg_arch> <out_dir> [version]" >&2; exit 2; }
		VER="${5:-0.8.0}"
		build_opengfw_ml_ipk "$2" "$3" "$4" "${VER#v}"
		;;
	luci)
		[ $# -ge 2 ] || { echo "usage: $0 luci <out_dir> [version]" >&2; exit 2; }
		VER="${3:-0.8.0}"
		build_luci_ipk "$2" "${VER#v}"
		;;
	*)
		echo "usage: $0 <opengfw|opengfw-ml|luci> ..." >&2
		exit 2
		;;
esac
